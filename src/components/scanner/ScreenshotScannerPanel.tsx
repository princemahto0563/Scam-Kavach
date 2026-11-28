import React, { useEffect, useId, useRef, useState } from 'react';
import {
  AlertTriangle,
  FileSearch,
  ImageUp,
  Link2,
  Loader2,
  Lock,
  Phone,
  QrCode,
  Trash2,
  Wallet,
} from 'lucide-react';
import type { Language, OcrScanResponse } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { useDelayedPending } from '../../hooks/useDelayedPending';
import { ApiClientError, postOcrScreenshot } from '../../services/apiClient';
import {
  deriveErrorSeverityAssessment,
  deriveOcrPreScanSeverityAssessment,
} from '../../utils/riskSeverity';
import { SeverityBadge } from '../common/SeverityBadge';

interface ScreenshotScannerPanelProps {
  language: Language;
  isScanning: boolean;
  onAnalyzeExtractedText: (text: string, ocrContext?: OcrScanResponse) => void;
}

const MAX_BYTES = 5 * 1024 * 1024;

function extractSafeHostname(urlOrPayload: string): string | null {
  try {
    const normalized = /^https?:\/\//i.test(urlOrPayload) ? urlOrPayload : `https://${urlOrPayload}`;
    const parsed = new URL(normalized);
    return parsed.hostname || null;
  } catch {
    return null;
  }
}

export const ScreenshotScannerPanel: React.FC<ScreenshotScannerPanelProps> = ({
  language,
  isScanning,
  onAnalyzeExtractedText,
}) => {
  const inputId = useId();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const previewUrlRef = useRef<string | null>(null);

  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [ocrResult, setOcrResult] = useState<OcrScanResponse | null>(null);
  const [editedText, setEditedText] = useState<string>('');
  const [ocrLangMode, setOcrLangMode] = useState<'eng+hin' | 'eng' | 'hin'>('eng+hin');
  const [isExtracting, setIsExtracting] = useState(false);
  const showOcrWakeHint = useDelayedPending(isExtracting, 2000);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const ocrCopy = translations.hero.ocr;

  useEffect(() => {
    return () => {
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
      }
    };
  }, []);

  const clearPreviewAndState = () => {
    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current);
      previewUrlRef.current = null;
    }
    setPreviewUrl(null);
    setFileName(null);
    setOcrResult(null);
    setEditedText('');
    setUploadError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleProcessFile = async (file: File) => {
    setUploadError(null);

    const validMime =
      file.type === 'image/png' ||
      file.type === 'image/jpeg' ||
      file.type === 'image/jpg' ||
      /\.(png|jpe?g)$/i.test(file.name);

    if (!validMime) {
      setUploadError(pickText(ocrCopy.invalidFileType, language));
      return;
    }

    if (file.size > MAX_BYTES) {
      setUploadError(pickText(ocrCopy.fileTooLarge, language));
      return;
    }

    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current);
    }
    const nextUrl = URL.createObjectURL(file);
    previewUrlRef.current = nextUrl;
    setPreviewUrl(nextUrl);
    setFileName(file.name);
    setOcrResult(null);
    setEditedText('');
    setIsExtracting(true);

    try {
      const response = await postOcrScreenshot(file, language, ocrLangMode);
      setOcrResult(response);
      setEditedText(response.extractedText);
    } catch (err) {
      if (err instanceof ApiClientError && err.kind === 'http' && err.message) {
        setUploadError(err.message);
      } else {
        setUploadError(pickText(ocrCopy.backendRequiredError, language));
      }
    } finally {
      setIsExtracting(false);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const chosen = e.target.files?.[0];
    if (chosen) {
      void handleProcessFile(chosen);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) {
      void handleProcessFile(dropped);
    }
  };

  const hasAnyEntities =
    ocrResult &&
    (ocrResult.qrPayloads.length > 0 ||
      ocrResult.detectedUrls.length > 0 ||
      ocrResult.detectedUpiIds.length > 0 ||
      ocrResult.detectedPhonesMasked.length > 0);

  return (
    <section
      id="screenshot-ocr-scanner"
      aria-label={pickText(ocrCopy.sectionTitle, language)}
      className="mt-6 rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-4 shadow-xs sm:p-6"
    >
      <div className="mb-4 flex flex-col gap-3 border-b border-[#D6CFC2] pb-3.5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <ImageUp className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
            <h2 className="font-display text-base font-bold text-[#14213D] sm:text-lg">
              {pickText(ocrCopy.sectionTitle, language)}
            </h2>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-[#475569]">
            {pickText(ocrCopy.sectionSubtitle, language)}
          </p>
        </div>

        {/* OCR Language Mode */}
        <div className="flex shrink-0 items-center gap-1.5">
          <label
            htmlFor="ocr-lang-select"
            className="font-mono text-[10px] font-semibold uppercase tracking-wide text-[#475569]"
          >
            {pickText(ocrCopy.langModeLabel, language)}:
          </label>
          <select
            id="ocr-lang-select"
            value={ocrLangMode}
            onChange={(e) => setOcrLangMode(e.target.value as 'eng+hin' | 'eng' | 'hin')}
            className="rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2 py-1 font-mono text-xs font-semibold text-[#14213D] focus-visible:outline-2 focus-visible:outline-[#D97706]"
          >
            <option value="eng+hin">EN + हिंदी</option>
            <option value="eng">EN</option>
            <option value="hin">हिंदी</option>
          </select>
        </div>
      </div>

      {/* Upload / Drag-and-Drop Zone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        className={`rounded-md border-2 border-dashed p-4 text-center transition-colors sm:p-5 ${
          isDragging
            ? 'border-[#D97706] bg-[#FFFBEB]'
            : 'border-[#D6CFC2] bg-[#FAF7F2] hover:border-[#14213D]/50'
        }`}
      >
        <input
          ref={fileInputRef}
          id={inputId}
          type="file"
          accept=".png,.jpg,.jpeg,image/png,image/jpeg"
          onChange={handleFileInputChange}
          className="sr-only"
        />

        <p className="text-xs font-medium text-[#14213D] sm:text-sm">
          {pickText(ocrCopy.dropPrompt, language)}
        </p>

        <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
          <button
            type="button"
            disabled={isExtracting}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#14213D] bg-[#FFFFFF] px-4 py-1.5 text-xs font-semibold text-[#14213D] transition-colors hover:bg-[#F1ECE3] disabled:opacity-55 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[38px]"
          >
            <ImageUp className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
            <span>{pickText(ocrCopy.chooseFileBtn, language)}</span>
          </button>

          {previewUrl && (
            <button
              type="button"
              onClick={clearPreviewAndState}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-1.5 text-xs font-semibold text-[#475569] transition-colors hover:border-[#B91C1C] hover:text-[#B91C1C] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[38px]"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{pickText(ocrCopy.clearImageBtn, language)}</span>
            </button>
          )}
        </div>
      </div>

      {/* Loading Indicator */}
      {isExtracting && (
        <div
          role="status"
          aria-live="polite"
          className="mt-4 space-y-1.5 rounded-md border border-[#D97706]/45 bg-[#FFFBEB] px-4 py-3 text-xs text-[#14213D]"
        >
          <div className="flex items-center gap-2.5 font-semibold">
            <Loader2 className="h-4 w-4 animate-spin text-[#D97706]" aria-hidden="true" />
            <span>{pickText(ocrCopy.extractingState, language)}</span>
          </div>
          {showOcrWakeHint && (
            <p className="leading-relaxed text-[#475569]">
              {pickText(translations.backendStatus.coldStartWaitHint, language)}
            </p>
          )}
        </div>
      )}

      {/* Upload / Validation Error */}
      {uploadError && (() => {
        const errSev = deriveErrorSeverityAssessment();
        return (
        <div
          role="alert"
          className="mt-4 space-y-1.5 rounded-md border border-[#B91C1C]/40 bg-[#FEF2F2] px-3.5 py-2.5 text-xs text-[#B91C1C]"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <p className="font-medium">{uploadError}</p>
            </div>
            <SeverityBadge level={errSev.level} language={language} compact />
          </div>
          <p className="text-[11px] text-[#7F1D1D]">{pickText(errSev.guidance, language)}</p>
        </div>
        );
      })()}

      {/* Side-by-Side Image Preview & Editable OCR Transcript */}
      {previewUrl && (
        <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Left: Uploaded Image Thumbnail */}
          <div className="lg:col-span-5">
            <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3">
              <div className="mb-2 flex items-center justify-between gap-2 text-[11px]">
                <span className="font-mono font-semibold uppercase tracking-wide text-[#475569]">
                  {pickText(ocrCopy.previewTitle, language)}
                </span>
                {fileName && (
                  <span
                    title={fileName}
                    className="max-w-[160px] truncate font-mono text-[10px] text-[#475569]"
                  >
                    {fileName}
                  </span>
                )}
              </div>
              <div className="flex max-h-[340px] items-center justify-center overflow-hidden rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2">
                <img
                  src={previewUrl}
                  alt={pickText(ocrCopy.previewTitle, language)}
                  className="max-h-[316px] w-auto object-contain"
                />
              </div>
            </div>
          </div>

          {/* Right: Editable Transcript & Extracted Entities */}
          <div className="space-y-4 lg:col-span-7">
            <div>
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="scam-kavach-ocr-editor"
                  className="text-xs font-semibold uppercase tracking-wide text-[#14213D]"
                >
                  {pickText(ocrCopy.editorLabel, language)}
                </label>
                {ocrResult && (() => {
                  const ocrPreSev = deriveOcrPreScanSeverityAssessment(ocrResult);
                  return (
                  <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                    <SeverityBadge level={ocrPreSev.level} language={language} compact />
                    {typeof ocrResult.ocrConfidence === 'number' && (
                      <span
                        className={`rounded border px-1.5 py-0.5 font-semibold ${
                          ocrResult.ocrConfidence < 80
                            ? 'border-[#B45309]/45 bg-[#FFFBEB] text-[#B45309]'
                            : 'border-[#15803D]/35 bg-[#F0FDF4] text-[#15803D]'
                        }`}
                      >
                        {pickText(ocrCopy.confidenceLabel, language)}: {Math.round(ocrResult.ocrConfidence)}%
                      </span>
                    )}
                    <span className="text-[#475569]">
                      {ocrResult.ocrLanguagesUsed.join('+')} · {ocrResult.processingMs} ms
                    </span>
                  </div>
                  );
                })()}
              </div>

              <textarea
                id="scam-kavach-ocr-editor"
                rows={5}
                maxLength={2000}
                value={editedText}
                onChange={(e) => setEditedText(e.target.value)}
                placeholder={pickText(ocrCopy.editorPlaceholder, language)}
                className="w-full resize-y rounded-md border border-[#D6CFC2] bg-[#FAF7F2] px-3.5 py-2.5 text-sm leading-relaxed text-[#14213D] focus:border-[#14213D] focus:bg-[#FFFFFF] focus:outline-none focus:ring-2 focus:ring-[#D97706]/40"
              />

              {ocrResult &&
                typeof ocrResult.ocrConfidence === 'number' &&
                ocrResult.ocrConfidence < 80 && (
                  <p className="mt-1.5 text-[11px] font-medium text-[#B45309]">
                    {pickText(ocrCopy.lowConfidenceHint, language)}
                  </p>
                )}

              <div className="mt-2.5 flex flex-wrap items-center justify-end gap-2">
                <button
                  type="button"
                  disabled={isExtracting || isScanning || editedText.trim().length < 4}
                  onClick={() => onAnalyzeExtractedText(editedText, ocrResult ?? undefined)}
                  className="inline-flex min-h-[40px] items-center justify-center gap-2 rounded-md border border-[#14213D] bg-[#14213D] px-4 py-2 text-xs font-bold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] disabled:cursor-not-allowed disabled:opacity-45 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                >
                  <FileSearch className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
                  <span>{pickText(ocrCopy.analyzeExtractedBtn, language)}</span>
                </button>
              </div>
            </div>

            {/* OCR Warnings (Hindi matra caveat / payment QR warning) */}
            {ocrResult && ocrResult.warnings.length > 0 && (
              <div className="space-y-2">
                {ocrResult.warnings.map((w, idx) => (
                  <div
                    key={idx}
                    className="flex items-start gap-2 rounded border border-[#B45309]/45 bg-[#FFFBEB] px-3 py-2 text-xs text-[#14213D]"
                  >
                    <AlertTriangle
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#B45309]"
                      aria-hidden="true"
                    />
                    <p className="leading-relaxed">{pickText(w, language)}</p>
                  </div>
                ))}
              </div>
            )}

            {/* QR Payloads + URL / UPI / Masked Phone Detections */}
            {ocrResult && (
              <div className="space-y-3 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] pb-2">
                  <span className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#14213D]">
                    <QrCode className="h-3.5 w-3.5 text-[#14213D]" aria-hidden="true" />
                    <span>{pickText(ocrCopy.qrHeading, language)}</span>
                  </span>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${
                      ocrResult.qrDecodeStatus === 'decoded'
                        ? 'border-[#15803D]/40 bg-[#F0FDF4] text-[#15803D]'
                        : ocrResult.qrDecodeStatus === 'unreadable'
                          ? 'border-[#B91C1C]/45 bg-[#FEF2F2] text-[#B91C1C]'
                          : 'border-[#D6CFC2] bg-[#FFFFFF] text-[#475569]'
                    }`}
                  >
                    {ocrResult.qrDecodeStatus === 'decoded'
                      ? pickText(ocrCopy.qrStatusDecoded, language)
                      : ocrResult.qrDecodeStatus === 'unreadable'
                        ? pickText(ocrCopy.qrStatusUnreadable, language)
                        : pickText(ocrCopy.qrStatusNotDetected, language)}
                  </span>
                </div>

                {!hasAnyEntities && ocrResult.qrDecodeStatus !== 'unreadable' && (
                  <p className="text-xs text-[#475569]">
                    {pickText(ocrCopy.noEntitiesFound, language)}
                  </p>
                )}

                {ocrResult.qrPayloads.length > 0 && (
                  <div>
                    <div className="space-y-2">
                      {ocrResult.qrPayloads.map((qr, qIdx) => {
                        const targetToAnalyze = qr.extractedUrls[0] ?? qr.rawContent;
                        const hostLabel = qr.extractedUrls[0]
                          ? extractSafeHostname(qr.extractedUrls[0])
                          : null;
                        return (
                          <div
                            key={qIdx}
                            className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5 text-xs"
                          >
                            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-[10px] font-bold text-[#475569]">
                                {qr.format}
                              </span>
                              {qr.isPaymentUri && (
                                <span className="rounded border border-[#B91C1C]/40 bg-[#FEF2F2] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#B91C1C]">
                                  {pickText(ocrCopy.paymentQrBadge, language)}
                                </span>
                              )}
                            </div>
                            <code className="block rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1.5 font-mono text-[11px] break-all text-[#14213D]">
                              {qr.rawContent}
                            </code>
                            {hostLabel && (
                              <p className="mt-1.5 font-mono text-[10px] text-[#475569]">
                                {pickText(ocrCopy.qrDomainLabel, language)}:{' '}
                                <span className="font-semibold text-[#14213D]">{hostLabel}</span>
                              </p>
                            )}
                            {targetToAnalyze.trim().length >= 4 && (
                              <button
                                type="button"
                                disabled={isScanning}
                                onClick={() => onAnalyzeExtractedText(targetToAnalyze, ocrResult ?? undefined)}
                                className="mt-2 inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#14213D] bg-[#FFFFFF] px-2.5 py-1 text-[11px] font-semibold text-[#14213D] hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-[#D97706] sm:min-h-[32px]"
                              >
                                <FileSearch className="h-3 w-3 text-[#D97706]" aria-hidden="true" />
                                <span>{pickText(ocrCopy.analyzeQrUrlBtn, language)}</span>
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {ocrResult.detectedUrls.length > 0 && (
                  <div>
                    <p className="mb-1.5 flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#14213D]">
                      <Link2 className="h-3.5 w-3.5 text-[#B45309]" aria-hidden="true" />
                      <span>{pickText(ocrCopy.urlsHeading, language)}</span>
                    </p>
                    <div className="space-y-1.5">
                      {ocrResult.detectedUrls.map((url, uIdx) => (
                        <div
                          key={uIdx}
                          className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2.5 py-1.5"
                        >
                          <code className="font-mono text-[11px] break-all text-[#14213D]">
                            {url}
                          </code>
                          <button
                            type="button"
                            disabled={isScanning}
                            onClick={() => onAnalyzeExtractedText(url, ocrResult ?? undefined)}
                            className="inline-flex min-h-[40px] shrink-0 items-center rounded border border-[#14213D] bg-[#FAF7F2] px-2.5 py-0.5 text-[11px] font-semibold text-[#14213D] hover:bg-[#F1ECE3] sm:min-h-[28px]"
                          >
                            {pickText(ocrCopy.analyzeUrlBtn, language)}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {ocrResult.detectedUpiIds.length > 0 && (
                  <div>
                    <p className="mb-1 flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#14213D]">
                      <Wallet className="h-3.5 w-3.5 text-[#14213D]" aria-hidden="true" />
                      <span>{pickText(ocrCopy.upiHeading, language)}</span>
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {ocrResult.detectedUpiIds.map((upi, idx) => (
                        <code
                          key={idx}
                          className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2 py-0.5 font-mono text-[11px] text-[#14213D]"
                        >
                          {upi}
                        </code>
                      ))}
                    </div>
                  </div>
                )}

                {ocrResult.detectedPhonesMasked.length > 0 && (
                  <div>
                    <p className="mb-1 flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#14213D]">
                      <Phone className="h-3.5 w-3.5 text-[#475569]" aria-hidden="true" />
                      <span>{pickText(ocrCopy.phonesHeading, language)}</span>
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {ocrResult.detectedPhonesMasked.map((phone, idx) => (
                        <code
                          key={idx}
                          className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2 py-0.5 font-mono text-[11px] text-[#475569]"
                        >
                          {phone}
                        </code>
                      ))}
                    </div>
                  </div>
                )}

                <div className="flex items-start gap-2 border-t border-[#D6CFC2] pt-2 text-[11px] text-[#475569]">
                  <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#15803D]" aria-hidden="true" />
                  <span>{pickText(ocrCopy.privacyNote, language)}</span>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
};
