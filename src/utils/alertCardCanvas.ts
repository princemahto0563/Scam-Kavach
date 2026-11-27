import type { FamilyAlertData } from './familyAlert.ts';

function wrapLines(
  ctx: CanvasRenderingContext2D,
  text: string,
  maxWidth: number
): string[] {
  const words = text.split(/\s+/);
  const lines: string[] = [];
  let current = '';

  for (const word of words) {
    const candidate = current ? `${current} ${word}` : word;
    if (ctx.measureText(candidate).width <= maxWidth) {
      current = candidate;
    } else {
      if (current) lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

const VERDICT_PALETTE = {
  DANGEROUS: { accent: '#B91C1C', bg: '#FEF2F2', border: '#B91C1C' },
  SUSPICIOUS: { accent: '#B45309', bg: '#FFFBEB', border: '#B45309' },
  SAFE: { accent: '#15803D', bg: '#F0FDF4', border: '#15803D' },
} as const;

export async function renderFamilyAlertCardPng(alertData: FamilyAlertData): Promise<Blob> {
  const width = 1200;
  const height = 700;
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;

  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Canvas 2D context is unavailable in this browser.');
  }

  const palette = VERDICT_PALETTE[alertData.verdict];

  // Editorial warm paper background
  ctx.fillStyle = '#FAF7F2';
  ctx.fillRect(0, 0, width, height);

  // Outer card surface
  ctx.fillStyle = '#FFFFFF';
  ctx.strokeStyle = '#14213D';
  ctx.lineWidth = 3;
  ctx.fillRect(36, 36, width - 72, height - 72);
  ctx.strokeRect(36, 36, width - 72, height - 72);

  // Top haldi & verdict strip
  ctx.fillStyle = '#14213D';
  ctx.fillRect(36, 36, width - 72, 88);
  ctx.fillStyle = '#D97706';
  ctx.fillRect(36, 124, width - 72, 8);

  // Brand title & tagline
  ctx.fillStyle = '#FFFFFF';
  ctx.font = 'bold 34px "Noto Sans Devanagari", system-ui, -apple-system, sans-serif';
  ctx.fillText(alertData.headerBrand, 68, 84);

  ctx.fillStyle = '#FCD34D';
  ctx.font = '600 18px "Noto Sans Devanagari", system-ui, -apple-system, sans-serif';
  ctx.fillText(alertData.tagline, 68, 108);

  // Family Alert badge in top-right
  const badgeText =
    alertData.language === 'hi' ? 'परिवार सुरक्षा चेतावनी' : 'FAMILY SAFETY ALERT';
  ctx.fillStyle = '#FFFFFF';
  ctx.font = 'bold 18px monospace';
  const badgeWidth = ctx.measureText(badgeText).width + 32;
  ctx.fillStyle = '#D97706';
  ctx.fillRect(width - 68 - badgeWidth, 58, badgeWidth, 42);
  ctx.fillStyle = '#14213D';
  ctx.fillText(badgeText, width - 68 - badgeWidth + 16, 85);

  // Verdict & Heuristic Score callout box
  ctx.fillStyle = palette.bg;
  ctx.strokeStyle = palette.border;
  ctx.lineWidth = 2.5;
  ctx.fillRect(68, 160, width - 136, 88);
  ctx.strokeRect(68, 160, width - 136, 88);

  ctx.fillStyle = palette.accent;
  ctx.font = 'bold 28px "Noto Sans Devanagari", system-ui, -apple-system, sans-serif';
  ctx.fillText(`${alertData.verdictLabel}  ·  ${alertData.categoryLabel}`, 92, 198);

  ctx.fillStyle = '#14213D';
  ctx.font = '600 19px monospace';
  ctx.fillText(alertData.heuristicScoreLine, 92, 230);

  // Main Warning Headline & Body
  ctx.fillStyle = '#14213D';
  ctx.font = 'bold 26px "Noto Sans Devanagari", system-ui, -apple-system, sans-serif';
  const warnLines = wrapLines(ctx, alertData.warningParagraph, width - 144).slice(0, 4);
  let cursorY = 296;
  for (const line of warnLines) {
    ctx.fillText(line, 68, cursorY);
    cursorY += 36;
  }

  // Main Signal Reason
  cursorY += 10;
  ctx.fillStyle = '#475569';
  ctx.font = '600 20px "Noto Sans Devanagari", system-ui, -apple-system, sans-serif';
  const reasonLines = wrapLines(ctx, alertData.mainReason, width - 144).slice(0, 2);
  for (const line of reasonLines) {
    ctx.fillText(line, 68, cursorY);
    cursorY += 28;
  }

  // Recommended Safety Action box
  const actionBoxY = Math.max(cursorY + 14, 466);
  ctx.fillStyle = '#F0FDF4';
  ctx.strokeStyle = '#15803D';
  ctx.lineWidth = 2;
  ctx.fillRect(68, actionBoxY, width - 136, 108);
  ctx.strokeRect(68, actionBoxY, width - 136, 108);

  ctx.fillStyle = '#15803D';
  ctx.font = 'bold 18px monospace';
  ctx.fillText(
    alertData.language === 'hi' ? 'आगे क्या करें (बचाव कदम)' : 'WHAT TO DO NEXT',
    88,
    actionBoxY + 30
  );

  ctx.fillStyle = '#14213D';
  ctx.font = '600 20px "Noto Sans Devanagari", system-ui, -apple-system, sans-serif';
  const actionLines = wrapLines(ctx, alertData.safetyAction, width - 176).slice(0, 2);
  let actionY = actionBoxY + 62;
  for (const line of actionLines) {
    ctx.fillText(line, 88, actionY);
    actionY += 28;
  }

  // Footer helpline & privacy bar
  ctx.fillStyle = '#475569';
  ctx.font = '600 17px monospace';
  const footerLine =
    alertData.language === 'hi'
      ? 'हेल्पलाइन: 1930  |  cybercrime.gov.in  |  व्यक्तिगत डेटा व संदिग्ध लिंक हटाए गए'
      : 'Helpline: 1930  |  cybercrime.gov.in  |  Personal info & links excluded';
  ctx.fillText(footerLine, 68, height - 62);

  return new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) {
        resolve(blob);
      } else {
        reject(new Error('Failed to encode warning card PNG.'));
      }
    }, 'image/png');
  });
}
