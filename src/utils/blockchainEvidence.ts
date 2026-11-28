import type {
  BlockchainAnchorResponse,
  BlockchainStatusResponse,
  BlockchainVerifyResponse,
  BundleExportMode,
  CanonicalEvidenceReport,
  CanonicalEvidenceSnapshotV2,
  EvidenceBundleChainRecord,
  EvidenceBundleV2,
  Language,
  LocalizedText,
  PrivacyMode,
  RedactedCanonicalEnvelopeV2,
  RedactedMetadataV2,
  ScanResult,
  V2BundleIntegrityCheck,
  V2CommitmentResult,
  V2CommitmentSecrets,
} from '../types/scan.ts';
import type { OcrEvidenceContext } from './reportKit.ts';
import {
  extractReportEntities,
  maskSensitiveEvidenceText,
} from './reportKit.ts';
import { getEffectiveDisplayVerdict } from './historyState.ts';
import { resolveScanSeverity } from './riskSeverity.ts';

export const POLYGON_AMOY_CHAIN_ID = 80002;
export const POLYGON_AMOY_CHAIN_HEX = '0x13882';
export const POLYGON_AMOY_NETWORK_NAME = 'Polygon Amoy Testnet';
export const POLYGON_AMOY_EXPLORER_BASE = 'https://amoy.polygonscan.com';

// Keccak-256 ABI selectors & event topics matching contracts/ScamKavachEvidenceRegistry.sol
export const ANCHOR_EVIDENCE_SELECTOR = '09561a57';
export const VERIFY_EVIDENCE_SELECTOR = '9136d41e';
export const EVIDENCE_ANCHORED_TOPIC0 =
  '0x015db38f95b60b8b91e4b580ce36ab364e135891266b0faf29585ee3b67421af';

const BYTES32_RE = /^0x[a-f0-9]{64}$/;
const TX_HASH_RE = /^0x[a-fA-F0-9]{64}$/;
const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;

const PHONE_EXTRACT_RE =
  /(?<!\d)(?:\+?91[\s.-]?|0)?[6-9](?:\d{9}|\d{4}[\s.-]\d{5}|\d{2}[\s.-]\d{3}[\s.-]\d{4}|\d{3}[\s.-]\d{3}[\s.-]\d{3})(?!\d)/g;

const UPI_EXTRACT_RE =
  /\b([a-z0-9][a-z0-9._-]{1,62}@(?:oksbi|okicici|okhdfcbank|okaxis|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|apl|upi|fbl|kotak|indus|barodampay|sbi|icici|hdfc|axis|idfcbank|aubank|yesbank|airtel|jio|waicici|wahdfcbank|wasbi|postbank))\b/gi;

export interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
  on?(event: string, listener: (...args: unknown[]) => void): void;
  removeListener?(event: string, listener: (...args: unknown[]) => void): void;
}

export async function sha256HexUtf8(text: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto SHA-256 is unavailable in this environment.');
  }
  const encoded = new TextEncoder().encode(text.normalize('NFC'));
  const digestBuffer = await subtle.digest('SHA-256', encoded);
  const bytes = Array.from(new Uint8Array(digestBuffer));
  return '0x' + bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

function sortJsonValue(val: unknown): unknown {
  if (Array.isArray(val)) {
    return val.map(sortJsonValue);
  }
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(val as Record<string, unknown>).sort()) {
      out[key] = sortJsonValue((val as Record<string, unknown>)[key]);
    }
    return out;
  }
  return val;
}

export function serializeCanonicalJson(report: CanonicalEvidenceReport): string {
  const normalized: CanonicalEvidenceReport = {
    complaintDraftSha256: report.complaintDraftSha256.toLowerCase(),
    containsPaymentQr: Boolean(report.containsPaymentQr),
    entityCounts: {
      maskedPhoneCount: report.entityCounts.maskedPhoneCount,
      maskedUpiCount: report.entityCounts.maskedUpiCount,
      urlCount: report.entityCounts.urlCount,
    },
    inputType: report.inputType,
    language: report.language,
    maskedFindingCategories: Array.from(
      new Set(report.maskedFindingCategories.map((c) => c.normalize('NFC').trim()).filter(Boolean))
    ).sort(),
    ocrUsed: Boolean(report.ocrUsed),
    reportId: report.reportId.normalize('NFC').trim(),
    riskScore: Math.round(report.riskScore),
    ruleIds: Array.from(
      new Set(report.ruleIds.map((r) => r.normalize('NFC').trim()).filter(Boolean))
    ).sort(),
    scamCategoryKey: report.scamCategoryKey.normalize('NFC').trim(),
    scanTimestamp: report.scanTimestamp.normalize('NFC').trim(),
    schemaVersion: 'scam-kavach.evidence-report.v1',
    severity: report.severity,
    urlDigests: Array.from(new Set(report.urlDigests.map((d) => d.toLowerCase()))).sort(),
    verdict: report.verdict,
  };
  return JSON.stringify(sortJsonValue(normalized));
}

export async function buildCanonicalEvidenceReport(params: {
  result: ScanResult;
  language: Language;
  complaintDraftText?: string;
  ocrEvidence?: OcrEvidenceContext | null;
}): Promise<{
  report: CanonicalEvidenceReport;
  canonicalJson: string;
  sha256Digest: string;
  anchorCalldata: string;
}> {
  const { result, language, complaintDraftText = '', ocrEvidence = null } = params;
  const effectiveVerdict = getEffectiveDisplayVerdict(result);
  const severityAssessment = resolveScanSeverity(result);

  const combinedSource = [result.input, ocrEvidence?.ocrResult.extractedText ?? '']
    .filter(Boolean)
    .join('\n');

  const uniqueUrls = Array.from(
    new Set(
      [
        ...result.urlAnatomyList.map((u) => u.rawUrl.trim()),
        ...(ocrEvidence?.ocrResult.detectedUrls ?? []).map((u) => u.trim()),
        ...(ocrEvidence?.ocrResult.qrPayloads.flatMap((q) => q.extractedUrls) ?? []).map((u) =>
          u.trim()
        ),
      ].filter(Boolean)
    )
  ).sort();

  const urlDigests = await Promise.all(uniqueUrls.map((u) => sha256HexUtf8(u)));

  const uniquePhones = new Set([
    ...(combinedSource.match(PHONE_EXTRACT_RE) ?? []),
    ...(ocrEvidence?.ocrResult.detectedPhonesMasked ?? []),
  ]);
  const uniqueUpis = new Set([
    ...(combinedSource.match(UPI_EXTRACT_RE) ?? []).map((s) => s.toLowerCase()),
    ...(ocrEvidence?.ocrResult.detectedUpiIds ?? []).map((s) => s.toLowerCase()),
  ]);

  const draftSha256 = await sha256HexUtf8(complaintDraftText.normalize('NFC').trim());

  const report: CanonicalEvidenceReport = {
    schemaVersion: 'scam-kavach.evidence-report.v1',
    reportId: result.id.normalize('NFC').trim(),
    scanTimestamp: result.timestamp.normalize('NFC').trim(),
    language,
    inputType: result.inputType,
    verdict: effectiveVerdict,
    severity: severityAssessment.level,
    riskScore: Math.round(result.riskScore),
    scamCategoryKey: result.scamCategoryKey.normalize('NFC').trim(),
    ruleIds: Array.from(new Set(result.ruleHits.map((r) => r.id.trim()).filter(Boolean))).sort(),
    maskedFindingCategories: Array.from(
      new Set(result.annotations.map((a) => a.category.trim()).filter(Boolean))
    ).sort(),
    urlDigests: Array.from(new Set(urlDigests)).sort(),
    entityCounts: {
      urlCount: uniqueUrls.length,
      maskedPhoneCount: uniquePhones.size,
      maskedUpiCount: uniqueUpis.size,
    },
    ocrUsed: Boolean(ocrEvidence && ocrEvidence.ocrResult.extractedText.trim().length > 0),
    containsPaymentQr: Boolean(ocrEvidence?.ocrResult.containsPaymentQr),
    complaintDraftSha256: draftSha256,
  };

  const canonicalJson = serializeCanonicalJson(report);
  const sha256Digest = await sha256HexUtf8(canonicalJson);
  const anchorCalldata = encodeAnchorCalldata(sha256Digest);

  return { report, canonicalJson, sha256Digest, anchorCalldata };
}

export function encodeAnchorCalldata(digestHex: string): string {
  const clean = digestHex.toLowerCase();
  if (!BYTES32_RE.test(clean)) {
    throw new Error('Digest must be a valid 32-byte 0x hex string.');
  }
  return `0x${ANCHOR_EVIDENCE_SELECTOR}${clean.slice(2)}`;
}

export function encodeVerifyCalldata(digestHex: string): string {
  const clean = digestHex.toLowerCase();
  if (!BYTES32_RE.test(clean)) {
    throw new Error('Digest must be a valid 32-byte 0x hex string.');
  }
  return `0x${VERIFY_EVIDENCE_SELECTOR}${clean.slice(2)}`;
}

export function decodeVerifyEvidenceHex(rawHex: string): {
  anchored: boolean;
  submitter: string | null;
  anchoredAt: number | null;
  blockNumber: number | null;
} {
  const clean = rawHex.startsWith('0x') ? rawHex.slice(2) : rawHex;
  if (clean.length < 256) {
    throw new Error('Malformed verifyEvidence ABI response.');
  }
  const anchored = BigInt('0x' + clean.slice(0, 64)) !== 0n;
  if (!anchored) {
    return { anchored: false, submitter: null, anchoredAt: null, blockNumber: null };
  }
  const submitter = '0x' + clean.slice(88, 128).toLowerCase();
  const anchoredAt = Number(BigInt('0x' + clean.slice(128, 192)));
  const blockNumber = Number(BigInt('0x' + clean.slice(192, 256)));
  return { anchored: true, submitter, anchoredAt, blockNumber };
}

export function buildValidAmoyExplorerUrl(
  txHash: string | null | undefined,
  explorerBase: string = POLYGON_AMOY_EXPLORER_BASE
): string | null {
  if (!txHash || !TX_HASH_RE.test(txHash)) {
    return null;
  }
  const cleanBase = explorerBase.trim().replace(/\/+$/, '');
  const lockedBase =
    cleanBase === POLYGON_AMOY_EXPLORER_BASE ? cleanBase : POLYGON_AMOY_EXPLORER_BASE;
  return `${lockedBase}/tx/${txHash}`;
}

export function isValidContractAddress(address: string | null | undefined): address is string {
  if (!address) return false;
  const clean = address.trim();
  if (!ADDRESS_RE.test(clean)) return false;
  return BigInt(clean) >= 0x100n;
}

export function getInjectedEip1193Provider(): Eip1193Provider | null {
  if (typeof window === 'undefined') return null;
  const eth = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
  if (!eth || typeof eth.request !== 'function') return null;
  return eth;
}

async function ensurePolygonAmoyNetwork(provider: Eip1193Provider): Promise<void> {
  const currentChain = String(await provider.request({ method: 'eth_chainId' }));
  if (currentChain.toLowerCase() === POLYGON_AMOY_CHAIN_HEX) {
    return;
  }
  try {
    await provider.request({
      method: 'wallet_switchEthereumChain',
      params: [{ chainId: POLYGON_AMOY_CHAIN_HEX }],
    });
  } catch (err) {
    const code = (err as { code?: number })?.code;
    if (code === 4902) {
      await provider.request({
        method: 'wallet_addEthereumChain',
        params: [
          {
            chainId: POLYGON_AMOY_CHAIN_HEX,
            chainName: POLYGON_AMOY_NETWORK_NAME,
            nativeCurrency: { name: 'POL', symbol: 'POL', decimals: 18 },
            rpcUrls: ['https://rpc-amoy.polygon.technology'],
            blockExplorerUrls: [POLYGON_AMOY_EXPLORER_BASE],
          },
        ],
      });
    } else {
      throw err;
    }
  }
  // Fail closed unless the active provider now confirms Polygon Amoy (0x13882)
  const verifiedChain = String(await provider.request({ method: 'eth_chainId' }));
  if (verifiedChain.toLowerCase() !== POLYGON_AMOY_CHAIN_HEX) {
    throw new Error('Wallet failed to switch to Polygon Amoy Testnet (0x13882).');
  }
}

interface WalletTxReceipt {
  status?: string;
  blockNumber?: string;
  to?: unknown;
  logs?: Array<{ address?: unknown; topics?: unknown }>;
}

const WALLET_INTEGRITY_DISCLAIMER: LocalizedText = {
  en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
  hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
};

function validateAnchorReceipt(params: {
  receipt: WalletTxReceipt | null | undefined;
  contractAddress: string;
  digest: string;
}): {
  receiptPresent: boolean;
  statusOk: boolean;
  targetValid: boolean;
  hasMatchingAnchorLog: boolean;
  conflictingDigest: string | null;
  blockNumber: number | null;
} {
  const { receipt, contractAddress, digest } = params;
  const cleanContract = contractAddress.toLowerCase();
  const cleanDigest = digest.toLowerCase();
  let parsedBlockNumber: number | null = null;
  if (
    receipt &&
    typeof receipt === 'object' &&
    typeof receipt.blockNumber === 'string' &&
    receipt.blockNumber.trim().length > 0
  ) {
    try {
      const n = Number(BigInt(receipt.blockNumber.trim()));
      if (Number.isFinite(n) && n >= 0) {
        parsedBlockNumber = n;
      }
    } catch {
      parsedBlockNumber = null;
    }
  }
  if (!receipt || typeof receipt !== 'object' || parsedBlockNumber === null) {
    return {
      receiptPresent: false,
      statusOk: false,
      targetValid: false,
      hasMatchingAnchorLog: false,
      conflictingDigest: null,
      blockNumber: null,
    };
  }

  const statusOk = typeof receipt.status === 'string' && receipt.status.toLowerCase() === '0x1';
  const targetValid = typeof receipt.to === 'string' && receipt.to.toLowerCase() === cleanContract;

  let hasMatchingAnchorLog = false;
  let conflictingDigest: string | null = null;
  if (Array.isArray(receipt.logs)) {
    for (const log of receipt.logs) {
      if (
        !log ||
        typeof log !== 'object' ||
        typeof log.address !== 'string' ||
        log.address.toLowerCase() !== cleanContract ||
        !Array.isArray(log.topics) ||
        log.topics.length < 2 ||
        typeof log.topics[0] !== 'string' ||
        log.topics[0].toLowerCase() !== EVIDENCE_ANCHORED_TOPIC0 ||
        typeof log.topics[1] !== 'string'
      ) {
        continue;
      }
      const topicDigest = log.topics[1].toLowerCase();
      if (topicDigest === cleanDigest) {
        hasMatchingAnchorLog = true;
      } else if (!conflictingDigest && BYTES32_RE.test(topicDigest)) {
        conflictingDigest = topicDigest;
      }
    }
  }

  return {
    receiptPresent: true,
    statusOk,
    targetValid,
    hasMatchingAnchorLog,
    conflictingDigest,
    blockNumber: parsedBlockNumber,
  };
}

export async function anchorWithBrowserWallet(params: {
  provider: Eip1193Provider;
  contractAddress: string;
  digest: string;
  userConsent: boolean;
  privacyAcknowledged: boolean;
  pollIntervalMs?: number;
  maxPollAttempts?: number;
}): Promise<BlockchainAnchorResponse> {
  const {
    provider,
    contractAddress,
    digest,
    userConsent,
    privacyAcknowledged,
    pollIntervalMs = 1500,
    maxPollAttempts = 12,
  } = params;

  if (!userConsent || !privacyAcknowledged) {
    return {
      status: 'consent_required',
      anchored: false,
      digest,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress,
      message: {
        en: 'Explicit user consent and privacy acknowledgement are required before opening wallet signing.',
        hi: 'वॉलेट हस्ताक्षर शुरू करने से पहले स्पष्ट सहमति और गोपनीयता पुष्टि आवश्यक है।',
      },
      integrityDisclaimer: {
        en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
        hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
      },
    };
  }

  if (!isValidContractAddress(contractAddress)) {
    return {
      status: 'not_configured',
      anchored: false,
      digest,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress: null,
      message: {
        en: 'Valid Polygon Amoy registry contract address is required before anchoring.',
        hi: 'एंकर करने से पहले मान्य Polygon Amoy कॉन्ट्रैक्ट पता आवश्यक है।',
      },
      integrityDisclaimer: {
        en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
        hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
      },
    };
  }

  try {
    const accounts = (await provider.request({ method: 'eth_requestAccounts' })) as string[];
    const from = accounts?.[0];
    if (!from || !ADDRESS_RE.test(from)) {
      return {
        status: 'failed',
        anchored: false,
        digest,
        network: POLYGON_AMOY_NETWORK_NAME,
        chainId: POLYGON_AMOY_CHAIN_ID,
        contractAddress,
        message: {
          en: 'No wallet account was authorized.',
          hi: 'कोई वॉलेट खाता अधिकृत नहीं हुआ।',
        },
        integrityDisclaimer: {
          en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
          hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
        },
      };
    }

    await ensurePolygonAmoyNetwork(provider);

    // Pre-check contract state to prevent unnecessary gas on duplicates
    const existingHex = String(
      await provider.request({
        method: 'eth_call',
        params: [{ to: contractAddress, data: encodeVerifyCalldata(digest) }, 'latest'],
      })
    );
    const decodedExisting = decodeVerifyEvidenceHex(existingHex);
    if (decodedExisting.anchored) {
      return {
        status: 'already_anchored',
        anchored: true,
        digest,
        network: POLYGON_AMOY_NETWORK_NAME,
        chainId: POLYGON_AMOY_CHAIN_ID,
        contractAddress,
        submitter: decodedExisting.submitter,
        anchoredAt: decodedExisting.anchoredAt,
        blockNumber: decodedExisting.blockNumber,
        message: {
          en: 'This exact report digest is already anchored on Polygon Amoy.',
          hi: 'यह रिपोर्ट हैश पहले से Polygon Amoy पर दर्ज है।',
        },
        integrityDisclaimer: {
          en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
          hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
        },
      };
    }

    // Fail closed if wallet disconnected or switched accounts between initial consent & signing
    const finalChain = String(await provider.request({ method: 'eth_chainId' }));
    if (finalChain.toLowerCase() !== POLYGON_AMOY_CHAIN_HEX) {
      throw new Error('Wallet left Polygon Amoy Testnet before transaction signing.');
    }
    const latestAccounts = (await provider.request({ method: 'eth_accounts' })) as string[] | null;
    const latestFirst =
      Array.isArray(latestAccounts) && latestAccounts.length > 0 ? latestAccounts[0] : '';
    if (!latestFirst || !ADDRESS_RE.test(latestFirst)) {
      return {
        status: 'failed',
        anchored: false,
        digest,
        network: POLYGON_AMOY_NETWORK_NAME,
        chainId: POLYGON_AMOY_CHAIN_ID,
        contractAddress,
        message: {
          en: 'Wallet disconnected or returned no authorized account before transaction signing. Nothing was sent.',
          hi: 'हस्ताक्षर से पहले वॉलेट डिस्कनेक्ट हो गया या कोई अधिकृत खाता नहीं मिला। कुछ भी नहीं भेजा गया।',
        },
        integrityDisclaimer: {
          en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
          hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
        },
      };
    }
    if (latestFirst.toLowerCase() !== from.toLowerCase()) {
      return {
        status: 'failed',
        anchored: false,
        digest,
        network: POLYGON_AMOY_NETWORK_NAME,
        chainId: POLYGON_AMOY_CHAIN_ID,
        contractAddress,
        message: {
          en: 'Active wallet account changed during signing preparation. Re-confirm consent with your intended account before retrying.',
          hi: 'तैयारी के दौरान सक्रिय वॉलेट खाता बदल गया। पुनः प्रयास करने से पहले नए खाते से स्पष्ट सहमति दें।',
        },
        integrityDisclaimer: {
          en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
          hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
        },
      };
    }
    const activeFrom = latestFirst;

    const calldata = encodeAnchorCalldata(digest);
    const txHash = String(
      await provider.request({
        method: 'eth_sendTransaction',
        params: [{ from: activeFrom, to: contractAddress, data: calldata }],
      })
    );

    if (!TX_HASH_RE.test(txHash)) {
      return {
        status: 'failed',
        anchored: false,
        digest,
        network: POLYGON_AMOY_NETWORK_NAME,
        chainId: POLYGON_AMOY_CHAIN_ID,
        contractAddress,
        message: {
          en: 'Wallet did not return a valid transaction hash.',
          hi: 'वॉलेट ने मान्य ट्रांज़ैक्शन हैश नहीं दिया।',
        },
        integrityDisclaimer: {
          en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
          hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
        },
      };
    }

    let receipt: WalletTxReceipt | null = null;
    for (let i = 0; i < Math.max(1, maxPollAttempts); i += 1) {
      const cand = (await provider.request({
        method: 'eth_getTransactionReceipt',
        params: [txHash],
      })) as WalletTxReceipt | null;
      if (cand && typeof cand.blockNumber === 'string' && cand.blockNumber.trim().length > 0) {
        receipt = cand;
        break;
      }
      if (i + 1 < maxPollAttempts) {
        await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
      }
    }

    const receiptCheck = validateAnchorReceipt({ receipt, contractAddress, digest });
    if (
      !receiptCheck.receiptPresent ||
      !receiptCheck.statusOk ||
      !receiptCheck.targetValid ||
      !receiptCheck.hasMatchingAnchorLog
    ) {
      const failureReason =
        !receiptCheck.receiptPresent || !receiptCheck.statusOk
          ? {
              en: 'Transaction was sent, but confirmed receipt (status 0x1) was not received or reverted.',
              hi: 'लेनदेन भेजा गया लेकिन सफल पुष्टि (status 0x1) प्राप्त नहीं हुई या विफल हो गई।',
            }
          : !receiptCheck.targetValid
            ? {
                en: 'Transaction receipt destination did not match configured registry contract.',
                hi: 'लेनदेन का गंतव्य पता कॉन्फ़िगर किए गए कॉन्ट्रैक्ट से मेल नहीं खाया।',
              }
            : {
                en: 'Transaction receipt succeeded, but no matching EvidenceAnchored event from the registry contract was emitted for this digest.',
                hi: 'लेनदेन रसीद मिली, लेकिन इस हैश के लिए कॉन्ट्रैक्ट का मान्य EvidenceAnchored इवेंट नहीं मिला।',
              };
      return {
        status: 'failed',
        anchored: false,
        digest,
        network: POLYGON_AMOY_NETWORK_NAME,
        chainId: POLYGON_AMOY_CHAIN_ID,
        contractAddress,
        txHash,
        explorerUrl: buildValidAmoyExplorerUrl(txHash),
        message: failureReason,
        integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
      };
    }

    return {
      status: 'anchored',
      anchored: true,
      digest,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress,
      txHash,
      explorerUrl: buildValidAmoyExplorerUrl(txHash),
      submitter: activeFrom.toLowerCase(),
      blockNumber: receiptCheck.blockNumber ?? undefined,
      message: {
        en: 'Report SHA-256 digest confirmed on Polygon Amoy Testnet.',
        hi: 'रिपोर्ट का SHA-256 हैश Polygon Amoy टेस्टनेट पर सफलतापूर्वक दर्ज हो गया।',
      },
      integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
    };
  } catch (err) {
    const code = (err as { code?: number })?.code;
    const rejected = code === 4001;
    return {
      status: rejected ? 'failed' : 'unavailable',
      anchored: false,
      digest,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress,
      message: rejected
        ? {
            en: 'Transaction request was rejected in your wallet. Nothing was anchored on-chain.',
            hi: 'वॉलेट में ट्रांज़ैक्शन अनुरोध अस्वीकार कर दिया गया। कुछ भी ऑन-चेन दर्ज नहीं हुआ।',
          }
        : {
            en: 'Wallet or Polygon Amoy network unavailable; transaction was not anchored.',
            hi: 'वॉलेट या Polygon Amoy नेटवर्क उपलब्ध नहीं; साक्ष्य दर्ज नहीं हो सका।',
          },
      integrityDisclaimer: {
        en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
        hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
      },
    };
  }
}

export async function verifyWithBrowserWallet(params: {
  provider: Eip1193Provider;
  contractAddress: string;
  recomputedDigest: string;
  expectedDigest?: string | null;
  txHash?: string | null;
}): Promise<BlockchainVerifyResponse> {
  const { provider, contractAddress, recomputedDigest, expectedDigest = null, txHash = null } =
    params;
  const cleanRecomputed = recomputedDigest.toLowerCase();
  const trimmedTxHash = typeof txHash === 'string' ? txHash.trim() : '';
  const validTxHash = trimmedTxHash && TX_HASH_RE.test(trimmedTxHash) ? trimmedTxHash : null;

  if (!isValidContractAddress(contractAddress)) {
    return {
      status: 'VERIFICATION_UNAVAILABLE',
      verified: false,
      recomputedDigest: cleanRecomputed,
      expectedDigest,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress: null,
      txHash: validTxHash,
      explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
      headline: {
        en: 'Valid Registry Contract Address Required',
        hi: 'मान्य रजिस्ट्री कॉन्ट्रैक्ट पता आवश्यक है',
      },
      explanation: {
        en: 'Configure a valid non-zero Polygon Amoy ScamKavachEvidenceRegistry address before verifying.',
        hi: 'सत्यापन से पहले मान्य गैर-शून्य Polygon Amoy कॉन्ट्रैक्ट पता कॉन्फ़िगर करें।',
      },
      integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
    };
  }

  if (trimmedTxHash.length > 0 && !validTxHash) {
    return {
      status: 'MISMATCH',
      verified: false,
      recomputedDigest: cleanRecomputed,
      expectedDigest: expectedDigest ? expectedDigest.toLowerCase() : null,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress,
      txHash: null,
      explorerUrl: null,
      headline: {
        en: 'Invalid Transaction Hash Format',
        hi: 'अमान्य ट्रांज़ैक्शन हैश प्रारूप',
      },
      explanation: {
        en: 'The supplied transaction hash is not a valid 32-byte Polygon Amoy transaction hash.',
        hi: 'दिया गया ट्रांज़ैक्शन हैश मान्य 32-बाइट Polygon Amoy हैश नहीं है।',
      },
      integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
    };
  }

  if (expectedDigest && cleanRecomputed !== expectedDigest.toLowerCase()) {
    return {
      status: 'MISMATCH',
      verified: false,
      recomputedDigest: cleanRecomputed,
      expectedDigest: expectedDigest.toLowerCase(),
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress,
      txHash: validTxHash,
      explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
      headline: {
        en: 'Evidence Digest Mismatch — Report Modified',
        hi: 'साक्ष्य हैश मेल नहीं खाया — रिपोर्ट बदली गई है',
      },
      explanation: {
        en: 'The current report produces a different SHA-256 digest than the originally anchored snapshot.',
        hi: 'वर्तमान रिपोर्ट का SHA-256 हैश पहले से दर्ज मूल हैश से अलग है।',
      },
      integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
    };
  }

  try {
    await ensurePolygonAmoyNetwork(provider);

    if (validTxHash) {
      const receipt = (await provider.request({
        method: 'eth_getTransactionReceipt',
        params: [validTxHash],
      })) as WalletTxReceipt | null;

      const receiptCheck = validateAnchorReceipt({
        receipt,
        contractAddress,
        digest: cleanRecomputed,
      });

      if (!receiptCheck.receiptPresent) {
        return {
          status: 'NOT_ANCHORED',
          verified: false,
          recomputedDigest: cleanRecomputed,
          expectedDigest: expectedDigest ? expectedDigest.toLowerCase() : null,
          network: POLYGON_AMOY_NETWORK_NAME,
          chainId: POLYGON_AMOY_CHAIN_ID,
          contractAddress,
          txHash: validTxHash,
          explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
          headline: {
            en: 'Transaction Receipt Missing or Pending on Polygon Amoy',
            hi: 'Polygon Amoy पर लेनदेन पुष्टि रसीद नहीं मिली या लंबित है',
          },
          explanation: {
            en: 'The supplied Amoy transaction does not yet have a mined confirmation receipt.',
            hi: 'संदर्भित Amoy लेनदेन की अभी माइन की गई पुष्टि रसीद उपलब्ध नहीं है।',
          },
          integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
        };
      }

      if (!receiptCheck.statusOk) {
        return {
          status: 'NOT_ANCHORED',
          verified: false,
          recomputedDigest: cleanRecomputed,
          expectedDigest: expectedDigest ? expectedDigest.toLowerCase() : null,
          network: POLYGON_AMOY_NETWORK_NAME,
          chainId: POLYGON_AMOY_CHAIN_ID,
          contractAddress,
          txHash: validTxHash,
          explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
          headline: {
            en: 'Transaction Did Not Succeed On-Chain',
            hi: 'यह लेनदेन ब्लॉकचेन पर सफल नहीं हुआ',
          },
          explanation: {
            en: 'The referenced Amoy transaction reverted or failed and did not confirm status 0x1.',
            hi: 'संदर्भित Amoy लेनदेन विफल रहा और इसकी सफल पुष्टि (status 0x1) नहीं हुई।',
          },
          integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
        };
      }

      if (!receiptCheck.targetValid) {
        return {
          status: 'MISMATCH',
          verified: false,
          recomputedDigest: cleanRecomputed,
          expectedDigest: expectedDigest ? expectedDigest.toLowerCase() : null,
          network: POLYGON_AMOY_NETWORK_NAME,
          chainId: POLYGON_AMOY_CHAIN_ID,
          contractAddress,
          txHash: validTxHash,
          explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
          headline: {
            en: 'Transaction Target Contract Mismatch',
            hi: 'लेनदेन लक्षित कॉन्ट्रैक्ट से मेल नहीं खाता',
          },
          explanation: {
            en: 'The supplied transaction receipt did not target the configured SCAM KAVACH registry contract address.',
            hi: 'दिया गया लेनदेन रसीद कॉन्फ़िगर किए गए SCAM KAVACH कॉन्ट्रैक्ट पते पर नहीं भेजा गया था।',
          },
          integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
        };
      }

      if (!receiptCheck.hasMatchingAnchorLog) {
        return {
          status: 'MISMATCH',
          verified: false,
          recomputedDigest: cleanRecomputed,
          expectedDigest:
            receiptCheck.conflictingDigest ??
            (expectedDigest ? expectedDigest.toLowerCase() : null),
          network: POLYGON_AMOY_NETWORK_NAME,
          chainId: POLYGON_AMOY_CHAIN_ID,
          contractAddress,
          txHash: validTxHash,
          explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
          headline: receiptCheck.conflictingDigest
            ? {
                en: 'Evidence Digest Mismatch Against On-Chain Transaction',
                hi: 'रिपोर्ट हैश ऑन-चेन लेनदेन से मेल नहीं खाया',
              }
            : {
                en: 'Transaction Receipt Missing Matching EvidenceAnchored Event',
                hi: 'लेनदेन रसीद में मान्य EvidenceAnchored इवेंट नहीं मिला',
              },
          explanation: receiptCheck.conflictingDigest
            ? {
                en: 'The supplied transaction anchored a different report digest than the one recomputed from this report.',
                hi: 'दिए गए लेनदेन में दर्ज हैश वर्तमान रिपोर्ट के दोबारा निकाले गए हैश से अलग है।',
              }
            : {
                en: 'The transaction receipt succeeded, but emitted no matching EvidenceAnchored event from this registry contract for the current digest.',
                hi: 'लेनदेन रसीद मिली, लेकिन इस कॉन्ट्रैक्ट से वर्तमान हैश का मान्य EvidenceAnchored इवेंट नहीं मिला।',
              },
          integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
        };
      }
    }

    const rawHex = String(
      await provider.request({
        method: 'eth_call',
        params: [{ to: contractAddress, data: encodeVerifyCalldata(cleanRecomputed) }, 'latest'],
      })
    );
    const decoded = decodeVerifyEvidenceHex(rawHex);
    if (decoded.anchored) {
      return {
        status: 'VERIFIED',
        verified: true,
        recomputedDigest: cleanRecomputed,
        expectedDigest: cleanRecomputed,
        network: POLYGON_AMOY_NETWORK_NAME,
        chainId: POLYGON_AMOY_CHAIN_ID,
        contractAddress,
        txHash: validTxHash,
        explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
        submitter: decoded.submitter,
        anchoredAt: decoded.anchoredAt,
        blockNumber: decoded.blockNumber,
        headline: {
          en: 'Report Integrity Verified on Polygon Amoy',
          hi: 'Polygon Amoy पर रिपोर्ट अखंडता सत्यापित',
        },
        explanation: {
          en: 'Recomputed SHA-256 digest matches the timestamped digest recorded on Polygon Amoy.',
          hi: 'रिपोर्ट का दोबारा निकाला गया SHA-256 हैश Polygon Amoy पर दर्ज हैश से मेल खाता है।',
        },
        integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
      };
    }

    return {
      status: 'NOT_ANCHORED',
      verified: false,
      recomputedDigest: cleanRecomputed,
      expectedDigest,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress,
      txHash: validTxHash,
      explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
      headline: {
        en: 'Digest Not Anchored on Polygon Amoy',
        hi: 'यह हैश Polygon Amoy पर दर्ज नहीं है',
      },
      explanation: {
        en: 'No matching record exists on the Polygon Amoy registry contract for this digest.',
        hi: 'इस हैश के लिए Polygon Amoy कॉन्ट्रैक्ट पर कोई प्रविष्टि नहीं मिली।',
      },
      integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
    };
  } catch {
    return {
      status: 'VERIFICATION_UNAVAILABLE',
      verified: false,
      recomputedDigest: cleanRecomputed,
      expectedDigest,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: POLYGON_AMOY_CHAIN_ID,
      contractAddress,
      txHash: validTxHash,
      explorerUrl: buildValidAmoyExplorerUrl(validTxHash),
      headline: {
        en: 'Blockchain Verification Unavailable',
        hi: 'ब्लॉकचेन सत्यापन अनुपलब्ध',
      },
      explanation: {
        en: 'Could not query Polygon Amoy via browser wallet.',
        hi: 'ब्राउज़र वॉलेट के माध्यम से Polygon Amoy से सत्यापन नहीं हो सका।',
      },
      integrityDisclaimer: WALLET_INTEGRITY_DISCLAIMER,
    };
  }
}

export type DefaultBlockchainStatus = BlockchainStatusResponse;

// ---------------------------------------------------------------------------
// Privacy v2 Keyed HMAC-SHA256 Commitments (scam-kavach.evidence-report.v2)
// ---------------------------------------------------------------------------

export const SCHEMA_VERSION_V2 = 'scam-kavach.evidence-report.v2' as const;
export const ZERO_BYTES32_HEX = `0x${'0'.repeat(64)}`;

const V2_DOMAIN_META = 'SCAM_KAVACH_V2_META';
const V2_DOMAIN_URLS = 'SCAM_KAVACH_V2_URLS';
const V2_DOMAIN_FINDINGS = 'SCAM_KAVACH_V2_FINDINGS';
const V2_DOMAIN_ENTITIES = 'SCAM_KAVACH_V2_ENTITIES';
const V2_DOMAIN_DRAFT = 'SCAM_KAVACH_V2_DRAFT';
const V2_DOMAIN_ANCHOR = 'SCAM_KAVACH_V2_ANCHOR';
// Strip ASCII control characters except \t, \n, \r (exact parity with backend V2_CONTROL_CHARS_RE)
// eslint-disable-next-line no-control-regex
const V2_CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;

export const V2_PRIVACY_GUARANTEE: LocalizedText = {
  en: 'Privacy v2 uses a secret 256-bit off-chain commitment key and CSRNG nonce with domain-separated HMAC-SHA256. Unsalted URL digests, draft hashes, timestamps, rules, and PII never enter canonical envelopes or Polygon Amoy calldata. Keep your exported private v2 bundle offline: anyone with your bundle commitmentKey can verify its contents.',
  hi: 'प्राइवेसी v2 ऑफ-चेन 256-बिट सीक्रेट कमिटमेंट कुंजी, CSRNG नॉन्स और डोमेन-पृथक HMAC-SHA256 का उपयोग करता है। बिना सॉल्ट वाले URL हैश, ड्राफ्ट हैश, टाइमस्टैम्प, नियम या व्यक्तिगत डेटा ब्लॉकचेन कॉलडेटा में नहीं जाते। निर्यात किए गए निजी v2 बंडल को सुरक्षित रखें; commitmentKey वाला व्यक्ति उसकी सामग्री सत्यापित कर सकता है।',
};

function cleanV2String(value: string): string {
  return (value || '').replace(V2_CONTROL_CHARS_RE, '').normalize('NFC');
}

function compareByCodePoint(a: string, b: string): number {
  const iterA = a[Symbol.iterator]();
  const iterB = b[Symbol.iterator]();
  while (true) {
    const nextA = iterA.next();
    const nextB = iterB.next();
    if (nextA.done && nextB.done) return 0;
    if (nextA.done) return -1;
    if (nextB.done) return 1;
    const cpA = nextA.value.codePointAt(0) ?? 0;
    const cpB = nextB.value.codePointAt(0) ?? 0;
    if (cpA !== cpB) return cpA - cpB;
  }
}

function normalizeV2SortedList(items: string[]): string[] {
  const unique = new Set<string>();
  for (const item of items) {
    const cleaned = cleanV2String(item).trim();
    if (cleaned) {
      unique.add(cleaned);
    }
  }
  return Array.from(unique).sort(compareByCodePoint);
}

function parseNonZeroBytes32Hex(hexValue: string, label: string): { clean: string; bytes: Uint8Array } {
  const clean = (hexValue || '').trim().toLowerCase();
  if (!BYTES32_RE.test(clean) || clean === ZERO_BYTES32_HEX) {
    throw new Error(`${label} must be a valid non-zero 32-byte 0x hex string.`);
  }
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    bytes[i] = parseInt(clean.slice(2 + i * 2, 4 + i * 2), 16);
  }
  return { clean, bytes };
}

function bytesToHexPrefixed(bytes: Uint8Array): string {
  return (
    '0x' +
    Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
  );
}

export function constantTimeHexEquals(a: string, b: string): boolean {
  const left = (a || '').trim().toLowerCase();
  const right = (b || '').trim().toLowerCase();
  if (left.length !== right.length || left.length === 0) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return diff === 0;
}

export function serializeCanonicalV2Json(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => serializeCanonicalV2Json(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort(compareByCodePoint);
  const entries = keys.map((key) => `${JSON.stringify(key)}:${serializeCanonicalV2Json(record[key])}`);
  return `{${entries.join(',')}}`;
}

export function generateV2Secrets(): V2CommitmentSecrets {
  const csrng = globalThis.crypto;
  if (!csrng || typeof csrng.getRandomValues !== 'function') {
    throw new Error('Cryptographically secure random generator is unavailable in this environment.');
  }
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const nonceBytes = new Uint8Array(32);
    const keyBytes = new Uint8Array(32);
    csrng.getRandomValues(nonceBytes);
    csrng.getRandomValues(keyBytes);
    const nonceHex = bytesToHexPrefixed(nonceBytes);
    const keyHex = bytesToHexPrefixed(keyBytes);
    if (nonceHex !== ZERO_BYTES32_HEX && keyHex !== ZERO_BYTES32_HEX && nonceHex !== keyHex) {
      return { bundleNonce: nonceHex, commitmentKey: keyHex };
    }
  }
  throw new Error('Failed to generate distinct non-zero CSRNG v2 commitment secrets.');
}

async function hmacSha256Domain(
  keyBytes: Uint8Array,
  domainTag: string,
  bundleNonce: string,
  canonicalPayload: string,
): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto HMAC-SHA256 is unavailable in this environment.');
  }
  const rawKeyBuffer = new Uint8Array(keyBytes).buffer;
  const cryptoKey = await subtle.importKey(
    'raw',
    rawKeyBuffer,
    { name: 'HMAC', hash: { name: 'SHA-256' } },
    false,
    ['sign'],
  );
  const messageBytes = new TextEncoder().encode(`${domainTag}|${bundleNonce}|${canonicalPayload}`);
  const signature = await subtle.sign('HMAC', cryptoKey, messageBytes);
  return bytesToHexPrefixed(new Uint8Array(signature));
}

export function buildCanonicalEvidenceSnapshotV2(params: {
  result: ScanResult;
  language: Language;
  privacyMode?: PrivacyMode;
  complaintDraftText?: string;
  ocrEvidence?: OcrEvidenceContext | null;
}): CanonicalEvidenceSnapshotV2 {
  const { result, language, privacyMode = 'masked', complaintDraftText, ocrEvidence } = params;
  const entities = extractReportEntities(result, ocrEvidence);
  const severity = resolveScanSeverity(result);
  const effectiveVerdict = getEffectiveDisplayVerdict(result);

  const maskIfNeeded = (val: string) =>
    privacyMode === 'masked' ? maskSensitiveEvidenceText(val) : val;

  const urls = normalizeV2SortedList(entities.urls);
  const phoneNumbers = normalizeV2SortedList(
    privacyMode === 'masked' ? entities.phonesMasked : entities.phonesRaw,
  );
  const upiIds = normalizeV2SortedList(
    privacyMode === 'masked' ? entities.upiIdsMasked : entities.upiIdsRaw,
  );
  const qrPayloads = normalizeV2SortedList(
    entities.qrPayloads.map((q) => maskIfNeeded(q.rawContent)),
  );
  const ruleIds = normalizeV2SortedList(result.ruleHits.map((r) => r.id));
  const ruleHitsSummary = normalizeV2SortedList(
    result.ruleHits.map((r) => `${r.id}:${r.severity}:${r.points}`),
  );
  const annotationCategories = normalizeV2SortedList(result.annotations.map((a) => a.category));
  const findingPhrases = normalizeV2SortedList(
    result.annotations.map((a) => maskIfNeeded(a.phrase)),
  );

  return {
    schemaVersion: SCHEMA_VERSION_V2,
    reportId: cleanV2String(result.id).trim(),
    scanTimestamp: cleanV2String(result.timestamp).trim(),
    language,
    inputType: result.inputType,
    verdict: effectiveVerdict,
    severity: severity.level,
    riskScore: Number(result.riskScore),
    scamCategoryKey: cleanV2String(result.scamCategoryKey).trim(),
    privacyMode,
    submittedText: cleanV2String(maskIfNeeded(result.input || '')),
    urls,
    phoneNumbers,
    upiIds,
    ruleIds,
    ruleHitsSummary,
    annotationCategories,
    findingPhrases,
    entityCounts: {
      urlCount: urls.length,
      maskedPhoneCount: phoneNumbers.length,
      maskedUpiCount: upiIds.length,
    },
    ocrUsed: Boolean(ocrEvidence && ocrEvidence.ocrResult.extractedText.trim().length > 0),
    ocrText: ocrEvidence?.ocrResult.extractedText
      ? cleanV2String(maskIfNeeded(ocrEvidence.ocrResult.extractedText))
      : '',
    containsPaymentQr: Boolean(ocrEvidence?.ocrResult.containsPaymentQr || qrPayloads.length > 0),
    qrPayloads,
    complaintDraft: complaintDraftText ? cleanV2String(maskIfNeeded(complaintDraftText)) : '',
  };
}

export function normalizeCanonicalEvidenceSnapshotV2(
  snapshot: CanonicalEvidenceSnapshotV2,
): CanonicalEvidenceSnapshotV2 {
  const urls = normalizeV2SortedList(snapshot.urls);
  const phoneNumbers = normalizeV2SortedList(snapshot.phoneNumbers);
  const upiIds = normalizeV2SortedList(snapshot.upiIds);
  const qrPayloads = normalizeV2SortedList(snapshot.qrPayloads);
  return {
    schemaVersion: SCHEMA_VERSION_V2,
    reportId: cleanV2String(snapshot.reportId).trim(),
    scanTimestamp: cleanV2String(snapshot.scanTimestamp).trim(),
    language: snapshot.language,
    inputType: snapshot.inputType,
    verdict: snapshot.verdict,
    severity: snapshot.severity,
    riskScore: Number(snapshot.riskScore),
    scamCategoryKey: cleanV2String(snapshot.scamCategoryKey).trim(),
    privacyMode: snapshot.privacyMode,
    submittedText: cleanV2String(snapshot.submittedText),
    urls,
    phoneNumbers,
    upiIds,
    ruleIds: normalizeV2SortedList(snapshot.ruleIds),
    ruleHitsSummary: normalizeV2SortedList(snapshot.ruleHitsSummary),
    annotationCategories: normalizeV2SortedList(snapshot.annotationCategories),
    findingPhrases: normalizeV2SortedList(snapshot.findingPhrases),
    entityCounts: {
      urlCount: Math.max(Number(snapshot.entityCounts?.urlCount ?? 0), urls.length),
      maskedPhoneCount: Math.max(
        Number(snapshot.entityCounts?.maskedPhoneCount ?? 0),
        phoneNumbers.length,
      ),
      maskedUpiCount: Math.max(Number(snapshot.entityCounts?.maskedUpiCount ?? 0), upiIds.length),
    },
    ocrUsed: Boolean(snapshot.ocrUsed),
    ocrText: cleanV2String(snapshot.ocrText),
    containsPaymentQr: Boolean(snapshot.containsPaymentQr),
    qrPayloads,
    complaintDraft: cleanV2String(snapshot.complaintDraft),
  };
}

export async function buildV2EvidenceCommitment(
  snapshot: CanonicalEvidenceSnapshotV2,
  providedSecrets?: V2CommitmentSecrets,
): Promise<V2CommitmentResult> {
  const secrets = providedSecrets ?? generateV2Secrets();
  const { clean: cleanNonce } = parseNonZeroBytes32Hex(secrets.bundleNonce, 'bundleNonce');
  const { clean: cleanKey, bytes: keyBytes } = parseNonZeroBytes32Hex(
    secrets.commitmentKey,
    'commitmentKey',
  );
  const norm = normalizeCanonicalEvidenceSnapshotV2(snapshot);

  const metaPayload = serializeCanonicalV2Json({
    schemaVersion: norm.schemaVersion,
    reportId: norm.reportId,
    scanTimestamp: norm.scanTimestamp,
    language: norm.language,
    inputType: norm.inputType,
    verdict: norm.verdict,
    severity: norm.severity,
    riskScore: norm.riskScore,
    scamCategoryKey: norm.scamCategoryKey,
    privacyMode: norm.privacyMode,
  });
  const urlsPayload = serializeCanonicalV2Json({
    urlCount: norm.urls.length,
    urls: norm.urls,
  });
  const findingsPayload = serializeCanonicalV2Json({
    ruleIds: norm.ruleIds,
    ruleHitsSummary: norm.ruleHitsSummary,
    annotationCategories: norm.annotationCategories,
    findingPhrases: norm.findingPhrases,
  });
  const entitiesPayload = serializeCanonicalV2Json({
    submittedText: norm.submittedText,
    phoneNumbers: norm.phoneNumbers,
    upiIds: norm.upiIds,
    entityCounts: norm.entityCounts,
    ocrUsed: norm.ocrUsed,
    ocrText: norm.ocrText,
    containsPaymentQr: norm.containsPaymentQr,
    qrPayloads: norm.qrPayloads,
  });
  const draftPayload = serializeCanonicalV2Json({
    complaintDraft: norm.complaintDraft,
  });

  const [
    metaCommitment,
    urlsCommitment,
    findingsCommitment,
    entitiesCommitment,
    draftCommitment,
  ] = await Promise.all([
    hmacSha256Domain(keyBytes, V2_DOMAIN_META, cleanNonce, metaPayload),
    hmacSha256Domain(keyBytes, V2_DOMAIN_URLS, cleanNonce, urlsPayload),
    hmacSha256Domain(keyBytes, V2_DOMAIN_FINDINGS, cleanNonce, findingsPayload),
    hmacSha256Domain(keyBytes, V2_DOMAIN_ENTITIES, cleanNonce, entitiesPayload),
    hmacSha256Domain(keyBytes, V2_DOMAIN_DRAFT, cleanNonce, draftPayload),
  ]);

  const redactedEnvelope: RedactedCanonicalEnvelopeV2 = {
    schemaVersion: SCHEMA_VERSION_V2,
    bundleNonce: cleanNonce,
    metaCommitment,
    urlsCommitment,
    findingsCommitment,
    entitiesCommitment,
    draftCommitment,
  };

  const redactedCanonicalJson = serializeCanonicalV2Json(redactedEnvelope);
  const anchorDigest = await hmacSha256Domain(
    keyBytes,
    V2_DOMAIN_ANCHOR,
    cleanNonce,
    redactedCanonicalJson,
  );

  return {
    schemaVersion: SCHEMA_VERSION_V2,
    redactedCanonicalJson,
    redactedEnvelope,
    anchorDigest,
    onChainPayloadBytes: 32,
    contractCalldata: encodeAnchorCalldata(anchorDigest),
    secrets: {
      bundleNonce: cleanNonce,
      commitmentKey: cleanKey,
    },
    privacyGuarantee: V2_PRIVACY_GUARANTEE,
  };
}

export const MAX_V2_BUNDLE_BYTES = 512 * 1024; // 512 KB limit against oversized bundle imports

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function hasPrototypePollutionKey(node: unknown, depth = 0): boolean {
  if (depth > 16 || !node || typeof node !== 'object') {
    return false;
  }
  if (Array.isArray(node)) {
    return node.some((item) => hasPrototypePollutionKey(item, depth + 1));
  }
  const obj = node as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_PROTO_KEYS.has(key) || Object.prototype.hasOwnProperty.call(obj, '__proto__')) {
      return true;
    }
    if (hasPrototypePollutionKey(obj[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

export function extractRedactedMetadataV2(snapshot: CanonicalEvidenceSnapshotV2): RedactedMetadataV2 {
  const norm = normalizeCanonicalEvidenceSnapshotV2(snapshot);
  return {
    schemaVersion: SCHEMA_VERSION_V2,
    reportId: norm.reportId,
    scanTimestamp: norm.scanTimestamp,
    language: norm.language,
    inputType: norm.inputType,
    verdict: norm.verdict,
    severity: norm.severity,
    riskScore: norm.riskScore,
    scamCategoryKey: norm.scamCategoryKey,
    privacyMode: norm.privacyMode,
  };
}

export async function verifyV2BundleIntegrity(params: {
  snapshot?: CanonicalEvidenceSnapshotV2 | null;
  secrets?: V2CommitmentSecrets;
  bundle?: EvidenceBundleV2 | null;
  expectedAnchorDigest?: string | null;
  expectedEnvelope?: RedactedCanonicalEnvelopeV2 | null;
  candidateDraftText?: string | null;
  candidateUrls?: string[] | null;
}): Promise<V2BundleIntegrityCheck> {
  const {
    snapshot: explicitSnapshot,
    secrets: explicitSecrets,
    bundle,
    expectedAnchorDigest: explicitExpectedDigest,
    expectedEnvelope: explicitExpectedEnvelope,
    candidateDraftText,
    candidateUrls,
  } = params;

  const targetSnapshot = explicitSnapshot ?? bundle?.snapshot ?? null;
  const secrets = explicitSecrets ?? bundle?.secrets;
  if (!secrets) {
    throw new Error('Verification requires v2 commitment secrets.');
  }
  const targetEnvelope = explicitExpectedEnvelope ?? bundle?.redactedEnvelope ?? null;
  const targetAnchorDigest = explicitExpectedDigest ?? bundle?.anchorDigest ?? null;

  if (targetSnapshot) {
    const recomputed = await buildV2EvidenceCommitment(targetSnapshot, secrets);
    const mismatchedSections: string[] = [];

    if (targetEnvelope) {
      const checks: Array<[keyof RedactedCanonicalEnvelopeV2, string, string]> = [
        ['bundleNonce', recomputed.redactedEnvelope.bundleNonce, targetEnvelope.bundleNonce],
        ['metaCommitment', recomputed.redactedEnvelope.metaCommitment, targetEnvelope.metaCommitment],
        ['urlsCommitment', recomputed.redactedEnvelope.urlsCommitment, targetEnvelope.urlsCommitment],
        ['findingsCommitment', recomputed.redactedEnvelope.findingsCommitment, targetEnvelope.findingsCommitment],
        ['entitiesCommitment', recomputed.redactedEnvelope.entitiesCommitment, targetEnvelope.entitiesCommitment],
        ['draftCommitment', recomputed.redactedEnvelope.draftCommitment, targetEnvelope.draftCommitment],
      ];
      for (const [field, gotVal, expVal] of checks) {
        if (!constantTimeHexEquals(gotVal, expVal)) {
          mismatchedSections.push(field);
        }
      }
    }

    let digestMatches = true;
    if (targetAnchorDigest) {
      const { clean: cleanExpected } = parseNonZeroBytes32Hex(
        targetAnchorDigest,
        'expectedAnchorDigest',
      );
      digestMatches = constantTimeHexEquals(recomputed.anchorDigest, cleanExpected);
      if (!digestMatches && !mismatchedSections.includes('anchorDigest')) {
        mismatchedSections.push('anchorDigest');
      }
    }

    return {
      matched: digestMatches && mismatchedSections.length === 0,
      verificationScope: explicitSnapshot && bundle ? 'candidate_override' : 'full_snapshot',
      recomputedAnchorDigest: recomputed.anchorDigest,
      recomputedEnvelope: recomputed.redactedEnvelope,
      mismatchedSections,
      candidateDraftMatched: null,
      candidateUrlsMatched: null,
    };
  }

  // Redacted-proof cross-device verification: recompute metaCommitment from redactedMetadata,
  // anchorDigest from redactedEnvelope, plus optional candidate draft/URLs without needing raw PII in the JSON.
  if (!bundle?.redactedMetadata || !targetEnvelope) {
    throw new Error('Redacted proof bundle requires redactedMetadata and redactedEnvelope for verification.');
  }

  const { clean: cleanNonce } = parseNonZeroBytes32Hex(secrets.bundleNonce, 'bundleNonce');
  const { bytes: keyBytes } = parseNonZeroBytes32Hex(secrets.commitmentKey, 'commitmentKey');
  const mismatchedSections: string[] = [];

  if (!constantTimeHexEquals(cleanNonce, targetEnvelope.bundleNonce)) {
    mismatchedSections.push('bundleNonce');
  }

  const metaPayload = serializeCanonicalV2Json({
    schemaVersion: SCHEMA_VERSION_V2,
    reportId: cleanV2String(bundle.redactedMetadata.reportId).trim(),
    scanTimestamp: cleanV2String(bundle.redactedMetadata.scanTimestamp).trim(),
    language: bundle.redactedMetadata.language,
    inputType: bundle.redactedMetadata.inputType,
    verdict: bundle.redactedMetadata.verdict,
    severity: bundle.redactedMetadata.severity,
    riskScore: Number(bundle.redactedMetadata.riskScore),
    scamCategoryKey: cleanV2String(bundle.redactedMetadata.scamCategoryKey).trim(),
    privacyMode: bundle.redactedMetadata.privacyMode,
  });

  const recomputedMetaCommitment = await hmacSha256Domain(
    keyBytes,
    V2_DOMAIN_META,
    cleanNonce,
    metaPayload,
  );
  if (!constantTimeHexEquals(recomputedMetaCommitment, targetEnvelope.metaCommitment)) {
    mismatchedSections.push('metaCommitment');
  }

  const normalizedEnvelope: RedactedCanonicalEnvelopeV2 = {
    schemaVersion: SCHEMA_VERSION_V2,
    bundleNonce: targetEnvelope.bundleNonce.toLowerCase(),
    metaCommitment: targetEnvelope.metaCommitment.toLowerCase(),
    urlsCommitment: targetEnvelope.urlsCommitment.toLowerCase(),
    findingsCommitment: targetEnvelope.findingsCommitment.toLowerCase(),
    entitiesCommitment: targetEnvelope.entitiesCommitment.toLowerCase(),
    draftCommitment: targetEnvelope.draftCommitment.toLowerCase(),
  };
  const recomputedEnvelopeJson = serializeCanonicalV2Json(normalizedEnvelope);
  const recomputedAnchorDigest = await hmacSha256Domain(
    keyBytes,
    V2_DOMAIN_ANCHOR,
    cleanNonce,
    recomputedEnvelopeJson,
  );

  if (targetAnchorDigest) {
    const { clean: cleanExpected } = parseNonZeroBytes32Hex(
      targetAnchorDigest,
      'expectedAnchorDigest',
    );
    if (!constantTimeHexEquals(recomputedAnchorDigest, cleanExpected)) {
      mismatchedSections.push('anchorDigest');
    }
  }

  let candidateDraftMatched: boolean | null = null;
  if (candidateDraftText !== undefined && candidateDraftText !== null && candidateDraftText.trim() !== '') {
    const cleanedDraft =
      bundle.redactedMetadata.privacyMode === 'masked'
        ? cleanV2String(maskSensitiveEvidenceText(candidateDraftText))
        : cleanV2String(candidateDraftText);
    const draftPayload = serializeCanonicalV2Json({ complaintDraft: cleanedDraft });
    const candDraftCommit = await hmacSha256Domain(keyBytes, V2_DOMAIN_DRAFT, cleanNonce, draftPayload);
    candidateDraftMatched = constantTimeHexEquals(candDraftCommit, targetEnvelope.draftCommitment);
    if (!candidateDraftMatched) {
      mismatchedSections.push('draftCommitment');
    }
  }

  let candidateUrlsMatched: boolean | null = null;
  if (candidateUrls && candidateUrls.length > 0) {
    const normalizedUrls = normalizeV2SortedList(candidateUrls);
    const urlsPayload = serializeCanonicalV2Json({
      urlCount: normalizedUrls.length,
      urls: normalizedUrls,
    });
    const candUrlsCommit = await hmacSha256Domain(keyBytes, V2_DOMAIN_URLS, cleanNonce, urlsPayload);
    candidateUrlsMatched = constantTimeHexEquals(candUrlsCommit, targetEnvelope.urlsCommitment);
    if (!candidateUrlsMatched) {
      mismatchedSections.push('urlsCommitment');
    }
  }

  return {
    matched: mismatchedSections.length === 0,
    verificationScope: 'redacted_proof_and_metadata',
    recomputedAnchorDigest,
    recomputedEnvelope: {
      ...normalizedEnvelope,
      metaCommitment: recomputedMetaCommitment,
    },
    mismatchedSections,
    candidateDraftMatched,
    candidateUrlsMatched,
  };
}

export function buildV2EvidenceBundle(params: {
  snapshot: CanonicalEvidenceSnapshotV2;
  commitment: V2CommitmentResult;
  chainRecord?: Partial<EvidenceBundleChainRecord>;
  exportMode?: BundleExportMode;
  allowUnmaskedSnapshot?: boolean;
}): EvidenceBundleV2 {
  const {
    snapshot,
    commitment,
    chainRecord,
    exportMode = 'redacted_proof',
    allowUnmaskedSnapshot = false,
  } = params;
  const normalizedSnapshot = normalizeCanonicalEvidenceSnapshotV2(snapshot);

  if (
    exportMode === 'portable_masked_snapshot' &&
    normalizedSnapshot.privacyMode !== 'masked' &&
    !allowUnmaskedSnapshot
  ) {
    throw new Error('Unmasked snapshot export requires explicit allowUnmaskedSnapshot confirmation.');
  }

  const baseBundle: EvidenceBundleV2 = {
    schemaVersion: SCHEMA_VERSION_V2,
    bundleType:
      exportMode === 'redacted_proof'
        ? 'redacted-offchain-verification-bundle'
        : 'private-offchain-verification-bundle',
    exportMode,
    exportedAt: new Date().toISOString(),
    privacyWarning:
      'CONFIDENTIAL VERIFICATION BUNDLE: Anyone possessing this file holds your private off-chain commitmentKey and bundleNonce, can inspect every included metadata or snapshot field, and can cryptographically verify or test candidate claims against its commitments. Keep this file private and do NOT publish it alongside your Polygon Amoy wallet address or transaction hash.',
    verificationInstructions: {
      en: 'Keep this JSON file private. To verify integrity on another device, load it into Scam Kavach > Blockchain Verification (v2 Bundle Check). Default redacted proof bundles omit raw messages, URLs, phones, UPIs, passwords, OTPs, OCR text, QR payloads, and complaint drafts while preserving cross-device metadata, envelope, and on-chain digest checks (with optional local verification of pasted evidence).',
      hi: 'इस JSON फ़ाइल को निजी रखें। किसी अन्य डिवाइस पर जांचने के लिए इसे Scam Kavach > ब्लॉकचेन सत्यापन (v2 बंडल जांच) में लोड करें। डिफ़ॉल्ट प्रूफ बंडल में मूल संदेश, URL, फ़ोन, UPI, पासवर्ड, OTP, OCR व शिकायत ड्राफ्ट शामिल नहीं होते।',
    },
    redactedMetadata: extractRedactedMetadataV2(normalizedSnapshot),
    secrets: {
      bundleNonce: commitment.secrets.bundleNonce,
      commitmentKey: commitment.secrets.commitmentKey,
    },
    redactedEnvelope: commitment.redactedEnvelope,
    anchorDigest: commitment.anchorDigest,
    chainRecord: {
      network: chainRecord?.network ?? POLYGON_AMOY_NETWORK_NAME,
      chainId: chainRecord?.chainId ?? POLYGON_AMOY_CHAIN_ID,
      contractAddress: chainRecord?.contractAddress ?? null,
      txHash: chainRecord?.txHash ?? null,
      explorerUrl: chainRecord?.explorerUrl ?? null,
      submitter: chainRecord?.submitter ?? null,
      blockNumber: chainRecord?.blockNumber ?? null,
    },
  };

  if (exportMode === 'portable_masked_snapshot') {
    baseBundle.snapshot = normalizedSnapshot;
  }

  return baseBundle;
}

export function parseV2EvidenceBundle(rawJson: string): EvidenceBundleV2 {
  if (typeof rawJson !== 'string' || !rawJson.trim()) {
    throw new Error('Evidence bundle JSON cannot be empty.');
  }
  const byteLength = new TextEncoder().encode(rawJson).length;
  if (byteLength > MAX_V2_BUNDLE_BYTES) {
    throw new Error(
      `Evidence bundle exceeds maximum allowed size (${Math.round(MAX_V2_BUNDLE_BYTES / 1024)} KB).`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('Selected file is not valid JSON.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Evidence bundle must be a JSON object.');
  }
  if (hasPrototypePollutionKey(parsed)) {
    throw new Error('Evidence bundle contains forbidden prototype keys.');
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schemaVersion !== SCHEMA_VERSION_V2) {
    throw new Error(
      `Unsupported schemaVersion "${String(obj.schemaVersion ?? 'missing')}". Expected "${SCHEMA_VERSION_V2}".`,
    );
  }

  const exportMode: BundleExportMode =
    obj.exportMode === 'portable_masked_snapshot'
      ? 'portable_masked_snapshot'
      : obj.exportMode === 'redacted_proof' || obj.exportMode === undefined
        ? 'redacted_proof'
        : (() => {
            throw new Error(`Unsupported exportMode "${String(obj.exportMode)}".`);
          })();

  const secrets = obj.secrets as Record<string, unknown> | undefined;
  const envelope = obj.redactedEnvelope as Record<string, unknown> | undefined;
  const snapshot = obj.snapshot as Record<string, unknown> | undefined;
  const metadata = obj.redactedMetadata as Record<string, unknown> | undefined;

  if (!secrets || typeof secrets !== 'object' || Array.isArray(secrets)) {
    throw new Error('Evidence bundle is missing private verification secrets.');
  }
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) || envelope.schemaVersion !== SCHEMA_VERSION_V2) {
    throw new Error('Evidence bundle is missing a valid redactedEnvelope.');
  }

  const { clean: cleanSecretNonce } = parseNonZeroBytes32Hex(
    String(secrets.bundleNonce ?? ''),
    'secrets.bundleNonce',
  );
  parseNonZeroBytes32Hex(String(secrets.commitmentKey ?? ''), 'secrets.commitmentKey');
  parseNonZeroBytes32Hex(String(obj.anchorDigest ?? ''), 'anchorDigest');

  const { clean: cleanEnvNonce } = parseNonZeroBytes32Hex(
    String(envelope.bundleNonce ?? ''),
    'redactedEnvelope.bundleNonce',
  );
  parseNonZeroBytes32Hex(String(envelope.metaCommitment ?? ''), 'redactedEnvelope.metaCommitment');
  parseNonZeroBytes32Hex(String(envelope.urlsCommitment ?? ''), 'redactedEnvelope.urlsCommitment');
  parseNonZeroBytes32Hex(String(envelope.findingsCommitment ?? ''), 'redactedEnvelope.findingsCommitment');
  parseNonZeroBytes32Hex(String(envelope.entitiesCommitment ?? ''), 'redactedEnvelope.entitiesCommitment');
  parseNonZeroBytes32Hex(String(envelope.draftCommitment ?? ''), 'redactedEnvelope.draftCommitment');

  if (!constantTimeHexEquals(cleanSecretNonce, cleanEnvNonce)) {
    throw new Error('Bundle secrets.bundleNonce does not match redactedEnvelope.bundleNonce.');
  }

  if (exportMode === 'portable_masked_snapshot') {
    if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot) || snapshot.schemaVersion !== SCHEMA_VERSION_V2) {
      throw new Error('Portable snapshot bundle is missing a valid v2 snapshot.');
    }
  }

  const metaSource = metadata ?? snapshot;
  if (!metaSource || typeof metaSource !== 'object' || Array.isArray(metaSource)) {
    throw new Error('Evidence bundle is missing v2 redactedMetadata or snapshot.');
  }
  if (typeof metaSource.reportId !== 'string' || !metaSource.reportId.trim()) {
    throw new Error('Evidence bundle metadata is missing a valid reportId.');
  }
  if (typeof metaSource.scanTimestamp !== 'string' || !metaSource.scanTimestamp.trim()) {
    throw new Error('Evidence bundle metadata is missing a valid scanTimestamp.');
  }
  const riskScore = Number(metaSource.riskScore);
  if (!Number.isFinite(riskScore) || riskScore < 0 || riskScore > 96) {
    throw new Error('Evidence bundle metadata contains an out-of-range riskScore.');
  }
  if (metaSource.language !== 'en' && metaSource.language !== 'hi') {
    throw new Error('Evidence bundle metadata contains an invalid language.');
  }
  if (
    metaSource.inputType !== 'empty' &&
    metaSource.inputType !== 'url' &&
    metaSource.inputType !== 'message' &&
    metaSource.inputType !== 'mixed'
  ) {
    throw new Error('Evidence bundle metadata contains an invalid inputType.');
  }
  if (
    metaSource.verdict !== 'SAFE' &&
    metaSource.verdict !== 'SUSPICIOUS' &&
    metaSource.verdict !== 'DANGEROUS'
  ) {
    throw new Error('Evidence bundle metadata contains an invalid verdict.');
  }
  if (
    metaSource.severity !== 'LOW' &&
    metaSource.severity !== 'MEDIUM' &&
    metaSource.severity !== 'HIGH' &&
    metaSource.severity !== 'UNKNOWN' &&
    metaSource.severity !== 'UNAVAILABLE'
  ) {
    throw new Error('Evidence bundle metadata contains an invalid severity.');
  }
  if (metaSource.privacyMode !== 'masked' && metaSource.privacyMode !== 'unmasked') {
    throw new Error('Evidence bundle metadata contains an invalid privacyMode.');
  }

  const cleanMeta: RedactedMetadataV2 = {
    schemaVersion: SCHEMA_VERSION_V2,
    reportId: cleanV2String(String(metaSource.reportId)).trim(),
    scanTimestamp: cleanV2String(String(metaSource.scanTimestamp)).trim(),
    language: metaSource.language,
    inputType: metaSource.inputType,
    verdict: metaSource.verdict,
    severity: metaSource.severity,
    riskScore,
    scamCategoryKey: cleanV2String(String(metaSource.scamCategoryKey ?? '')).trim() || 'unknown',
    privacyMode: metaSource.privacyMode,
  };

  return {
    ...(obj as unknown as EvidenceBundleV2),
    exportMode,
    redactedMetadata: cleanMeta,
    snapshot:
      snapshot && typeof snapshot === 'object'
        ? normalizeCanonicalEvidenceSnapshotV2(snapshot as unknown as CanonicalEvidenceSnapshotV2)
        : undefined,
  };
}

export const parseEvidenceBundleJson = parseV2EvidenceBundle;
