import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Link2,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
  Wallet,
  XCircle,
} from 'lucide-react';
import type {
  BlockchainAnchorResponse,
  BlockchainStatusResponse,
  BlockchainVerifyResponse,
  CanonicalEvidenceSnapshotV2,
  EvidenceBundleV2,
  Language,
  PrivacyMode,
  ScanResult,
  V2BundleIntegrityCheck,
  V2CommitmentResult,
  V2CommitmentSecrets,
} from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import {
  anchorWithBrowserWallet,
  buildCanonicalEvidenceReport,
  buildCanonicalEvidenceSnapshotV2,
  buildV2EvidenceBundle,
  buildV2EvidenceCommitment,
  buildValidAmoyExplorerUrl,
  generateV2Secrets,
  getInjectedEip1193Provider,
  isValidContractAddress,
  MAX_V2_BUNDLE_BYTES,
  parseV2EvidenceBundle,
  POLYGON_AMOY_NETWORK_NAME,
  verifyV2BundleIntegrity,
  verifyWithBrowserWallet,
} from '../../utils/blockchainEvidence';
import {
  fetchBlockchainStatus,
  postBlockchainAnchor,
  postBlockchainVerify,
} from '../../services/apiClient';
import type { OcrEvidenceContext } from '../../utils/reportKit';

interface BlockchainEvidenceCardProps {
  result: ScanResult;
  language: Language;
  complaintDraftText?: string;
  ocrEvidence?: OcrEvidenceContext | null;
  sectionId?: string;
}

const TX_HASH_VALID_RE = /^0x[a-fA-F0-9]{64}$/;

export const BlockchainEvidenceCard: React.FC<BlockchainEvidenceCardProps> = ({
  result,
  language,
  complaintDraftText = '',
  ocrEvidence = null,
  sectionId = 'blockchain-evidence-verification',
}) => {
  const isHi = language === 'hi';
  const copy = translations.blockchain;
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [statusInfo, setStatusInfo] = useState<BlockchainStatusResponse | null>(null);
  const [customContractOverride, setCustomContractOverride] = useState('');

  // Privacy v2 (default) vs Legacy v1 compatibility verification mode
  const [schemaMode, setSchemaMode] = useState<'v2' | 'v1'>('v2');
  const [bundlePrivacyMode, setBundlePrivacyMode] = useState<PrivacyMode>('masked');
  const [includeMaskedSnapshotInBundle, setIncludeMaskedSnapshotInBundle] = useState(false);
  const [v2Secrets, setV2Secrets] = useState<V2CommitmentSecrets | null>(() => {
    try {
      return generateV2Secrets();
    } catch {
      return null;
    }
  });
  const [v2Snapshot, setV2Snapshot] = useState<CanonicalEvidenceSnapshotV2 | null>(null);
  const [v2State, setV2State] = useState<V2CommitmentResult | null>(null);

  const [canonicalState, setCanonicalState] = useState<{
    canonicalJson: string;
    sha256Digest: string;
    anchorCalldata: string;
    reportPayload: Awaited<ReturnType<typeof buildCanonicalEvidenceReport>>['report'];
  } | null>(null);
  const [canonicalError, setCanonicalError] = useState<string | null>(null);

  const [userConsent, setUserConsent] = useState(false);
  const [privacyAcknowledged, setPrivacyAcknowledged] = useState(false);
  const [walletSwitchNotice, setWalletSwitchNotice] = useState(false);

  const [isAnchoring, setIsAnchoring] = useState(false);
  const [anchorOutcome, setAnchorOutcome] = useState<BlockchainAnchorResponse | null>(null);

  const [expectedDigestInput, setExpectedDigestInput] = useState('');
  const [txHashInput, setTxHashInput] = useState('');
  const [isVerifying, setIsVerifying] = useState(false);
  const [verifyOutcome, setVerifyOutcome] = useState<BlockchainVerifyResponse | null>(null);

  // Loaded / cross-device external v2 JSON bundle inspection
  const [bundleJsonInput, setBundleJsonInput] = useState('');
  const [bundleCandidateDraft, setBundleCandidateDraft] = useState('');
  const [bundleCandidateUrls, setBundleCandidateUrls] = useState('');
  const [bundleIntegrityOutcome, setBundleIntegrityOutcome] = useState<{
    bundle: EvidenceBundleV2;
    check: V2BundleIntegrityCheck;
    onChainOutcome: BlockchainVerifyResponse | null;
  } | null>(null);
  const [bundleError, setBundleError] = useState<string | null>(null);
  const [isVerifyingBundle, setIsVerifyingBundle] = useState(false);

  const [copiedKind, setCopiedKind] = useState<'digest' | 'tx' | 'bundle' | null>(null);

  const hasInjectedWallet = useMemo(() => Boolean(getInjectedEip1193Provider()), []);

  useEffect(() => {
    let cancelled = false;
    fetchBlockchainStatus()
      .then((info) => {
        if (!cancelled) setStatusInfo(info);
      })
      .catch(() => {
        if (!cancelled) setStatusInfo(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const provider = getInjectedEip1193Provider();
    if (!provider || typeof provider.on !== 'function') return undefined;
    const handleWalletStateChange = () => {
      setAnchorOutcome(null);
      setVerifyOutcome(null);
      setUserConsent(false);
      setPrivacyAcknowledged(false);
      setWalletSwitchNotice(true);
    };
    provider.on('accountsChanged', handleWalletStateChange);
    provider.on('chainChanged', handleWalletStateChange);
    return () => {
      provider.removeListener?.('accountsChanged', handleWalletStateChange);
      provider.removeListener?.('chainChanged', handleWalletStateChange);
    };
  }, []);

  // Recompute v2 HMAC commitment (off-chain only) AND legacy v1 fallback when report changes
  useEffect(() => {
    let cancelled = false;

    const computeBoth = async () => {
      try {
        const snapshot = buildCanonicalEvidenceSnapshotV2({
          result,
          language,
          privacyMode: bundlePrivacyMode,
          complaintDraftText,
          ocrEvidence,
        });
        const secretsToUse = v2Secrets ?? generateV2Secrets();
        if (!v2Secrets && !cancelled) {
          setV2Secrets(secretsToUse);
        }
        const builtV2 = await buildV2EvidenceCommitment(snapshot, secretsToUse);
        const builtV1 = await buildCanonicalEvidenceReport({
          result,
          language,
          complaintDraftText,
          ocrEvidence,
        });
        if (cancelled) return;
        setV2Snapshot(snapshot);
        setV2State(builtV2);
        setCanonicalState({
          canonicalJson: builtV1.canonicalJson,
          sha256Digest: builtV1.sha256Digest,
          anchorCalldata: builtV1.anchorCalldata,
          reportPayload: builtV1.report,
        });
        setCanonicalError(null);
      } catch {
        if (cancelled) return;
        setCanonicalError(
          isHi
            ? 'इस ब्राउज़र वातावरण में क्रिप्टोग्राफ़िक हैश गणना उपलब्ध नहीं है।'
            : 'Unable to compute deterministic cryptographic commitment in this browser.'
        );
      }
    };

    void computeBoth();
    return () => {
      cancelled = true;
    };
  }, [result, language, bundlePrivacyMode, complaintDraftText, ocrEvidence, v2Secrets, isHi]);

  const effectiveContractAddress = isValidContractAddress(statusInfo?.contractAddress)
    ? statusInfo!.contractAddress!
    : isValidContractAddress(customContractOverride)
      ? customContractOverride.trim()
      : null;

  const activeDigest =
    schemaMode === 'v2' ? v2State?.anchorDigest ?? null : canonicalState?.sha256Digest ?? null;

  const canAttemptAnchor =
    Boolean(activeDigest) &&
    schemaMode === 'v2' &&
    userConsent &&
    privacyAcknowledged &&
    !isAnchoring;

  const handleCopy = async (value: string, kind: 'digest' | 'tx' | 'bundle') => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKind(kind);
      window.setTimeout(() => setCopiedKind(null), 2000);
    } catch {
      // Clipboard blocked silently handled
    }
  };

  const handleRotateSecrets = () => {
    try {
      setV2Secrets(generateV2Secrets());
      setAnchorOutcome(null);
      setVerifyOutcome(null);
    } catch {
      // Ignore if CSRNG unavailable
    }
  };

  const handleDownloadV2Bundle = () => {
    if (!v2Snapshot || !v2State) return;
    const bundle = buildV2EvidenceBundle({
      snapshot: v2Snapshot,
      commitment: v2State,
      exportMode: includeMaskedSnapshotInBundle ? 'portable_masked_snapshot' : 'redacted_proof',
      allowUnmaskedSnapshot: bundlePrivacyMode === 'unmasked' && includeMaskedSnapshotInBundle,
      chainRecord: {
        contractAddress: anchorOutcome?.contractAddress ?? effectiveContractAddress,
        txHash: anchorOutcome?.txHash ?? (txHashInput.trim() || null),
        explorerUrl: anchorOutcome?.explorerUrl ?? buildValidAmoyExplorerUrl(anchorOutcome?.txHash),
        submitter: anchorOutcome?.submitter ?? null,
        blockNumber: anchorOutcome?.blockNumber ?? null,
      },
    });
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const safeId = result.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32) || 'report';
    link.href = url;
    link.download = `scam-kavach-${safeId}-v2-evidence-bundle.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    setCopiedKind('bundle');
    window.setTimeout(() => setCopiedKind(null), 2500);
  };

  const handleAnchor = async () => {
    if (!activeDigest || schemaMode !== 'v2' || !userConsent || !privacyAcknowledged) return;
    setIsAnchoring(true);
    setVerifyOutcome(null);

    try {
      // NEVER transmit v2Secrets.commitmentKey or snapshot off-device; ONLY bytes32 activeDigest enters tx/RPC
      if (statusInfo?.serverSignerConfigured) {
        const res = await postBlockchainAnchor({
          digest: activeDigest,
          userConsent,
          privacyAcknowledged,
        });
        setAnchorOutcome(res);
        if (res.anchored) {
          setExpectedDigestInput(res.digest);
          if (res.txHash) setTxHashInput(res.txHash);
        }
        return;
      }

      const provider = getInjectedEip1193Provider();
      if (provider && effectiveContractAddress) {
        const walletRes = await anchorWithBrowserWallet({
          provider,
          contractAddress: effectiveContractAddress,
          digest: activeDigest,
          userConsent,
          privacyAcknowledged,
        });
        setAnchorOutcome(walletRes);
        if (walletRes.anchored) {
          setExpectedDigestInput(walletRes.digest);
          if (walletRes.txHash) setTxHashInput(walletRes.txHash);
        }
        return;
      }

      const fallbackStatus = await postBlockchainAnchor({
        digest: activeDigest,
        userConsent,
        privacyAcknowledged,
      }).catch(() => ({
        status: 'not_configured' as const,
        anchored: false,
        digest: activeDigest,
        network: POLYGON_AMOY_NETWORK_NAME,
        chainId: 80002,
        contractAddress: effectiveContractAddress,
        message: {
          en: 'No Polygon Amoy RPC signer or browser Web3 wallet with contract address is currently configured. You can still download your private v2 bundle locally.',
          hi: 'अभी न तो सर्वर Amoy साइनर सेट है और न ही कॉन्ट्रैक्ट के साथ ब्राउज़र वॉलेट जुड़ा है। फिर भी आप अपना निजी v2 बंडल स्थानीय रूप से डाउनलोड कर सकते हैं।',
        },
        integrityDisclaimer: {
          en: 'Blockchain verification proves digest integrity only, not whether allegations are true.',
          hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
        },
      }));
      setAnchorOutcome(fallbackStatus);
    } finally {
      setIsAnchoring(false);
    }
  };

  const queryOnChainDigest = async (
    digestHex: string,
    expectedHex: string | null,
    txHex: string | null,
    legacyV1Report?: Awaited<ReturnType<typeof buildCanonicalEvidenceReport>>['report'],
  ): Promise<BlockchainVerifyResponse> => {
    const cleanTx = txHex && TX_HASH_VALID_RE.test(txHex) ? txHex : null;
    // In v2, send ONLY the bytes32 digest — NEVER send commitmentKey or private snapshot to backend!
    const backendVerify = await postBlockchainVerify(
      legacyV1Report
        ? { report: legacyV1Report, expectedDigest: expectedHex, txHash: cleanTx }
        : { digest: digestHex, expectedDigest: expectedHex, txHash: cleanTx },
    ).catch(() => null);

    if (backendVerify && backendVerify.status !== 'VERIFICATION_UNAVAILABLE') {
      return backendVerify;
    }

    const provider = getInjectedEip1193Provider();
    if (provider && effectiveContractAddress) {
      return verifyWithBrowserWallet({
        provider,
        contractAddress: effectiveContractAddress,
        recomputedDigest: digestHex,
        expectedDigest: expectedHex,
        txHash: cleanTx,
      });
    }

    if (backendVerify) {
      return backendVerify;
    }

    return {
      status: 'VERIFICATION_UNAVAILABLE',
      verified: false,
      recomputedDigest: digestHex,
      expectedDigest: expectedHex,
      network: POLYGON_AMOY_NETWORK_NAME,
      chainId: 80002,
      contractAddress: effectiveContractAddress,
      headline: {
        en: 'Blockchain Verification Unavailable (Offline or Unconfigured)',
        hi: 'ब्लॉकचेन सत्यापन अनुपलब्ध (ऑफ़लाइन या सेट नहीं)',
      },
      explanation: {
        en: 'Connect to the backend with Polygon Amoy RPC configured or connect a Web3 wallet on Polygon Amoy with a deployed contract address.',
        hi: 'Polygon Amoy RPC वाले बैकएंड या Amoy कॉन्ट्रैक्ट वाले ब्राउज़र वॉलेट से कनेक्ट करें।',
      },
      integrityDisclaimer: {
        en: 'Blockchain verification proves digest timestamp integrity only, not truth of allegations.',
        hi: 'ब्लॉकचेन सत्यापन केवल हैश अखंडता प्रमाणित करता है, आरोपों की सत्यता नहीं।',
      },
    };
  };

  const handleVerify = async () => {
    if (!activeDigest) return;
    setIsVerifying(true);
    const cleanExpected = expectedDigestInput.trim().toLowerCase() || null;
    const cleanTx = txHashInput.trim() || null;

    try {
      const outcome = await queryOnChainDigest(
        activeDigest,
        cleanExpected,
        cleanTx,
        schemaMode === 'v1' ? canonicalState?.reportPayload : undefined,
      );
      setVerifyOutcome(outcome);
    } finally {
      setIsVerifying(false);
    }
  };

  const handleVerifyExternalBundle = async (rawText?: string) => {
    const source = rawText ?? bundleJsonInput;
    if (!source.trim()) return;
    setIsVerifyingBundle(true);
    setBundleError(null);
    setBundleIntegrityOutcome(null);

    try {
      const byteLength = new TextEncoder().encode(source).length;
      if (byteLength > MAX_V2_BUNDLE_BYTES) {
        throw new Error(
          isHi
            ? `बंडल आकार सुरक्षा सीमा (${Math.round(MAX_V2_BUNDLE_BYTES / 1024)} KB) से अधिक है।`
            : `Bundle JSON exceeds the ${Math.round(MAX_V2_BUNDLE_BYTES / 1024)} KB safety limit.`,
        );
      }
      const parsed = parseV2EvidenceBundle(source);
      const urlsList = bundleCandidateUrls
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const check = await verifyV2BundleIntegrity({
        bundle: parsed,
        expectedAnchorDigest: parsed.anchorDigest,
        candidateDraftText: bundleCandidateDraft.trim() || null,
        candidateUrls: urlsList.length > 0 ? urlsList : null,
      });

      let onChainOutcome: BlockchainVerifyResponse | null = null;
      if (check.matched) {
        onChainOutcome = await queryOnChainDigest(
          check.recomputedAnchorDigest,
          parsed.anchorDigest,
          parsed.chainRecord?.txHash ?? null,
        );
      }

      setBundleIntegrityOutcome({
        bundle: parsed,
        check,
        onChainOutcome,
      });
    } catch (err) {
      setBundleError(err instanceof Error ? err.message : 'Unable to parse v2 evidence bundle.');
    } finally {
      setIsVerifyingBundle(false);
    }
  };

  const handleBundleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_V2_BUNDLE_BYTES) {
      setBundleError(
        isHi
          ? `चयनित फ़ाइल सीमा (${Math.round(MAX_V2_BUNDLE_BYTES / 1024)} KB) से बड़ी है।`
          : `Selected bundle file exceeds the ${Math.round(MAX_V2_BUNDLE_BYTES / 1024)} KB limit.`,
      );
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      setBundleJsonInput(text);
      await handleVerifyExternalBundle(text);
    } catch {
      setBundleError(
        isHi ? 'चयनित बंडल फ़ाइल पढ़ी नहीं जा सकी।' : 'Could not read the selected JSON bundle file.',
      );
    } finally {
      e.target.value = '';
    }
  };

  const validAnchorExplorer = buildValidAmoyExplorerUrl(anchorOutcome?.txHash);
  const validVerifyExplorer = buildValidAmoyExplorerUrl(verifyOutcome?.txHash);

  return (
    <section
      id={sectionId}
      aria-label={pickText(copy.title, language)}
      className="dossier-card overflow-hidden bg-[#FFFFFF]"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b-2 border-[#D97706] bg-[#14213D] px-5 py-3.5 text-white">
        <div className="flex items-start gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded border border-white/25 bg-white/10">
            <Link2 className="h-4 w-4 text-[#FACC15]" aria-hidden="true" />
          </div>
          <div>
            <p className="font-mono text-[10px] font-bold uppercase tracking-widest text-[#FCD34D]">
              {pickText(copy.eyebrow, language)}
            </p>
            <h3 className="font-display text-base font-bold sm:text-lg">
              {pickText(copy.title, language)}
            </h3>
          </div>
        </div>

        <span className="inline-flex items-center gap-1.5 rounded border border-white/25 bg-white/10 px-2.5 py-1 font-mono text-[10px] font-semibold">
          <Lock className="h-3 w-3 text-[#FCD34D]" aria-hidden="true" />
          <span>
            {schemaMode === 'v2'
              ? isHi
                ? 'प्राइवेसी v2 · 32-बाइट HMAC हैश'
                : 'Privacy v2 · HMAC Digest Only'
              : isHi
                ? 'लिगेसी v1 · SHA-256 हैश'
                : 'Legacy v1 · SHA-256 Only'}
          </span>
        </span>
      </div>

      <div className="space-y-4 p-5 text-xs">
        <p className="leading-relaxed text-[#475569]">{pickText(copy.subtitle, language)}</p>

        {/* Schema Version Switcher: Privacy v2 Default vs Legacy v1 Verification */}
        <div className="no-print flex flex-wrap items-center gap-2 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-2.5">
          <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#14213D]">
            {isHi ? 'कमिटमेंट प्रारूप:' : 'Commitment format:'}
          </span>
          <button
            type="button"
            onClick={() => {
              setSchemaMode('v2');
              setVerifyOutcome(null);
            }}
            className={`min-h-[40px] rounded px-2.5 py-1 text-[11px] font-bold transition-colors sm:min-h-[30px] ${
              schemaMode === 'v2'
                ? 'bg-[#14213D] text-white'
                : 'border border-[#D6CFC2] bg-white text-[#475569] hover:text-[#14213D]'
            }`}
          >
            {pickText(copy.v2ModeLabel, language)}
          </button>
          <button
            type="button"
            onClick={() => {
              setSchemaMode('v1');
              setVerifyOutcome(null);
            }}
            className={`min-h-[40px] rounded px-2.5 py-1 text-[11px] font-semibold transition-colors sm:min-h-[30px] ${
              schemaMode === 'v1'
                ? 'bg-[#14213D] text-white'
                : 'border border-[#D6CFC2] bg-white text-[#475569] hover:text-[#14213D]'
            }`}
          >
            {pickText(copy.v1LegacyModeLabel, language)}
          </button>
        </div>

        {/* Network & Privacy Breakdown */}
        <div className="grid grid-cols-1 gap-3 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5 sm:grid-cols-2">
          <div>
            <p className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#14213D]">
              {pickText(copy.whatGoesOnChainTitle, language)}
            </p>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[#334155]">
              <li>
                {isHi ? (
                  <>
                    <strong>ऑफ़लाइन निजी रहता है:</strong> आपकी सीक्रेट{' '}
                    <code>commitmentKey</code>, मूल संदेश, URL, फ़ोन, UPI ID, OTP, OCR डेटा,
                    टाइमस्टैम्प, नियम और शिकायत मसौदा।
                  </>
                ) : (
                  <>
                    <strong>Kept private off-chain:</strong> your secret{' '}
                    <code>commitmentKey</code>, raw scam text, URLs, phones, UPI IDs, OTPs, OCR
                    text, timestamps, rule hits, and complaint wording.
                  </>
                )}
              </li>
              <li>
                {isHi ? (
                  <>
                    <strong>Polygon Amoy पर सार्वजनिक होता है:</strong> 32-बाइट{' '}
                    <code>anchorDigest</code>, आपका वॉलेट पता (<code>msg.sender</code>), और ब्लॉक
                    समय। एक ही वॉलेट का बार-बार उपयोग करने से समय-संबंध दिख सकता है।
                  </>
                ) : (
                  <>
                    <strong>Public on Polygon Amoy:</strong> the 32-byte{' '}
                    <code>anchorDigest</code>, signing wallet address (<code>msg.sender</code>), and
                    block timestamp (reusing a wallet links those transactions).
                  </>
                )}
              </li>
            </ul>
          </div>

          <div className="space-y-1.5 rounded border border-[#D6CFC2] bg-white p-3 font-mono text-[11px]">
            <p className="font-bold text-[#14213D]">
              {isHi ? 'नेटवर्क: Polygon Amoy टेस्टनेट (80002)' : 'Network: Polygon Amoy Testnet (Chain 80002)'}
            </p>
            <p className="text-[#475569]">
              {isHi ? 'मोड:' : 'Signing mode:'}{' '}
              <span className="font-semibold text-[#14213D]">
                {statusInfo?.serverSignerConfigured
                  ? isHi
                    ? 'सर्वर साइनर सक्रिय'
                    : 'Server Signer Configured'
                  : hasInjectedWallet
                    ? isHi
                      ? 'ब्राउज़र वॉलेट (MetaMask / EIP-1193)'
                      : 'User Browser Wallet (MetaMask / EIP-1193)'
                    : isHi
                      ? 'अकॉन्फ़िगर्ड (वॉलेट/RPC प्रतीक्षित)'
                      : 'Unconfigured (Waiting for Wallet / RPC)'}
              </span>
            </p>
            <p className="break-all text-[#475569]">
              {isHi ? 'कॉन्ट्रैक्ट:' : 'Contract:'}{' '}
              <span>
                {effectiveContractAddress ?? (isHi ? 'सेट नहीं किया गया' : 'Not configured')}
              </span>
            </p>
            {!statusInfo?.contractAddress && (
              <div className="pt-1">
                <input
                  type="text"
                  aria-label={isHi ? 'Amoy कॉन्ट्रैक्ट पता (वैकल्पिक)' : 'Deployed Amoy Contract Address (optional)'}
                  value={customContractOverride}
                  onChange={(e) => setCustomContractOverride(e.target.value)}
                  placeholder={isHi ? 'वैकल्पिक Amoy कॉन्ट्रैक्ट पता (0x...)' : 'Optional deployed Amoy contract (0x...)'}
                  className="w-full rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2 py-1 text-[10.5px] text-[#14213D] focus:border-[#14213D] focus:outline-none"
                />
              </div>
            )}
          </div>
        </div>

        {/* Deterministic Commitment Digest & Private Bundle Download */}
        {canonicalError ? (
          <p className="rounded border border-[#B91C1C]/40 bg-[#FEF2F2] p-3 text-xs text-[#B91C1C]">
            {canonicalError}
          </p>
        ) : (
          activeDigest && (
            <div className="space-y-2.5 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[11px] font-bold uppercase tracking-wide text-[#14213D]">
                  {schemaMode === 'v2'
                    ? isHi
                      ? 'v2 कीड कमिटमेंट डाइजेस्ट (bytes32)'
                      : 'Privacy v2 Keyed Anchor Digest (bytes32)'
                    : isHi
                      ? 'लिगेसी v1 SHA-256 डाइजेस्ट (bytes32)'
                      : 'Legacy v1 SHA-256 Digest (bytes32)'}
                </span>
                <div className="flex flex-wrap items-center gap-1.5">
                  {schemaMode === 'v2' && (
                    <button
                      type="button"
                      onClick={handleRotateSecrets}
                      className="inline-flex min-h-[40px] items-center gap-1 rounded border border-[#D6CFC2] bg-white px-2.5 py-1 font-mono text-[10px] font-semibold text-[#475569] hover:border-[#14213D] hover:text-[#14213D] sm:min-h-[30px]"
                    >
                      <RefreshCw className="h-3 w-3" aria-hidden="true" />
                      <span>{isHi ? 'नई कुंजी व नॉन्स बनाएं' : 'Rotate Key & Nonce'}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void handleCopy(activeDigest, 'digest')}
                    className="inline-flex min-h-[40px] items-center gap-1 rounded border border-[#D6CFC2] bg-white px-2.5 py-1 font-mono text-[10px] font-semibold text-[#14213D] hover:border-[#14213D] sm:min-h-[30px]"
                  >
                    {copiedKind === 'digest' ? (
                      <>
                        <Check className="h-3 w-3 text-[#15803D]" aria-hidden="true" />
                        <span className="text-[#15803D]">{isHi ? 'कॉपी हुआ' : 'Copied'}</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        <span>{pickText(copy.copyDigestBtn, language)}</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              <code
                data-testid={schemaMode === 'v2' ? 'v2-anchor-digest' : 'canonical-sha256-digest'}
                className="block break-all rounded border border-[#D6CFC2] bg-white px-2.5 py-1.5 font-mono text-[11px] font-semibold text-[#14213D]"
              >
                {activeDigest}
              </code>

              {schemaMode === 'v2' && v2State && (
                <>
                  <div className="space-y-2 rounded border border-[#D6CFC2] bg-white p-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <label className="flex cursor-pointer items-center gap-2 text-[11px] text-[#334155]">
                        <input
                          type="checkbox"
                          checked={includeMaskedSnapshotInBundle}
                          onChange={(e) => {
                            setIncludeMaskedSnapshotInBundle(e.target.checked);
                            if (!e.target.checked) setBundlePrivacyMode('masked');
                          }}
                          className="h-3.5 w-3.5 rounded border-[#14213D] text-[#D97706]"
                        />
                        <span>
                          {isHi
                            ? 'वैकल्पिक: बंडल JSON में मास्क किया गया स्नैपशॉट शामिल करें (डिफ़ॉल्ट बंद — केवल प्रूफ व मेटाडेटा सहेजता है)'
                            : 'Optional: embed masked evidence snapshot inside JSON (OFF by default — proof-only export omits messages, URLs, PII & drafts)'}
                        </span>
                      </label>

                      <button
                        type="button"
                        onClick={handleDownloadV2Bundle}
                        data-testid="download-v2-bundle-btn"
                        className="inline-flex min-h-[42px] items-center gap-1.5 rounded border border-[#14213D] bg-[#14213D] px-3 py-1.5 text-[11px] font-bold text-white hover:bg-[#1E2E52] sm:min-h-[34px]"
                      >
                        <Download className="h-3.5 w-3.5 text-[#FCD34D]" aria-hidden="true" />
                        <span>
                          {copiedKind === 'bundle'
                            ? isHi
                              ? 'निजी v2 बंडल सहेजा गया'
                              : 'Private v2 Bundle Saved'
                            : pickText(copy.downloadBundleBtn, language)}
                        </span>
                      </button>
                    </div>

                    {includeMaskedSnapshotInBundle && (
                      <label className="flex cursor-pointer items-center gap-2 border-t border-[#E2DDD3] pt-2 text-[11px] text-[#334155]">
                        <input
                          type="checkbox"
                          checked={bundlePrivacyMode === 'masked'}
                          onChange={(e) => setBundlePrivacyMode(e.target.checked ? 'masked' : 'unmasked')}
                          className="h-3.5 w-3.5 rounded border-[#14213D] text-[#D97706]"
                        />
                        <span>
                          {isHi
                            ? 'स्नैपशॉट में फ़ोन, UPI, पासवर्ड व OTP मास्क रखें (अनुशंसित)'
                            : 'Mask phone numbers, UPI IDs, passwords & OTPs inside embedded snapshot (recommended)'}
                        </span>
                      </label>
                    )}
                  </div>

                  <p className="text-[11px] leading-relaxed text-[#92400E]">
                    {pickText(copy.bundleConfidentialWarning, language)}
                  </p>

                  <details className="text-[11px] text-[#475569]">
                    <summary className="cursor-pointer font-semibold text-[#14213D]">
                      {isHi
                        ? 'रिडैक्टेड v2 एनवेलप (केवल HMAC कमिटमेंट्स) व 36-बाइट कॉलडेटा देखें'
                        : 'Inspect Redacted v2 Envelope (zero raw text / zero urlDigests / zero keys) & Calldata'}
                    </summary>
                    <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-[#D6CFC2] bg-white p-2.5 font-mono text-[10px] text-[#14213D]">
                      {v2State.redactedCanonicalJson}
                    </pre>
                    <p className="mt-1 break-all font-mono text-[10px] text-[#475569]">
                      Calldata (`anchorEvidence(bytes32)`): {v2State.contractCalldata}
                    </p>
                  </details>
                </>
              )}

              {schemaMode === 'v1' && canonicalState && (
                <details className="text-[11px] text-[#475569]">
                  <summary className="cursor-pointer font-semibold text-[#14213D]">
                    {isHi
                      ? 'लिगेसी v1 कैनोनिकल JSON और कॉलडेटा देखें'
                      : 'Inspect Legacy v1 Canonical JSON & 36-byte Calldata (compatibility check only)'}
                  </summary>
                  <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-[#D6CFC2] bg-white p-2.5 font-mono text-[10px] text-[#14213D]">
                    {canonicalState.canonicalJson}
                  </pre>
                  <p className="mt-1 break-all font-mono text-[10px] text-[#475569]">
                    Calldata (`anchorEvidence(bytes32)`): {canonicalState.anchorCalldata}
                  </p>
                </details>
              )}
            </div>
          )
        )}

        {/* Mandatory Explicit Privacy & Consent Gate */}
        <div className="no-print space-y-2.5 rounded-md border-2 border-[#D97706]/45 bg-[#FFFBEB] p-3.5">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
            <div>
              <p className="font-bold text-[#14213D]">{pickText(copy.privacyWarningTitle, language)}</p>
              <p className="mt-0.5 text-[11px] leading-relaxed text-[#475569]">
                {isHi
                  ? 'कभी भी किसी साइट या ऐप में अपना सीड फ़्रेज़ या प्राइवेट वॉलेट कुंजी पेस्ट न करें। ब्राउज़र वॉलेट केवल MetaMask/EIP-1193 पॉपअप के ज़रिए लेनदेन पर हस्ताक्षर मांगता है। नए एंकर केवल प्राइवेसी v2 प्रारूप में भेजे जाते हैं।'
                  : 'Never share or paste a wallet seed phrase or private key anywhere. Browser anchoring only requests a MetaMask / EIP-1193 signature for `anchorEvidence(bytes32)`. New anchors use Privacy v2 only.'}
              </p>
            </div>
          </div>

          <label className="flex cursor-pointer items-start gap-2 text-xs text-[#14213D]">
            <input
              type="checkbox"
              checked={userConsent && privacyAcknowledged}
              onChange={(e) => {
                setUserConsent(e.target.checked);
                setPrivacyAcknowledged(e.target.checked);
                if (e.target.checked) {
                  setWalletSwitchNotice(false);
                }
              }}
              className="mt-0.5 h-4 w-4 rounded border-[#14213D] text-[#D97706] focus:ring-[#D97706]"
            />
            <span className="font-semibold leading-relaxed">
              {pickText(copy.consentCheckbox, language)}
            </span>
          </label>

          {walletSwitchNotice && (
            <p
              role="alert"
              className="rounded border border-[#B91C1C]/45 bg-[#FEF2F2] px-2.5 py-1.5 text-[11px] font-semibold text-[#B91C1C]"
            >
              {isHi
                ? 'वॉलेट खाता या नेटवर्क बदल गया है — हस्ताक्षर करने से पहले कृपया नए खाते की समीक्षा कर फिर से सहमति दें।'
                : 'Wallet account or network changed — please verify your intended account and re-confirm consent before anchoring.'}
            </p>
          )}

          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            <button
              type="button"
              disabled={!canAttemptAnchor}
              onClick={() => void handleAnchor()}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-md border border-[#14213D] bg-[#14213D] px-3.5 py-2 text-xs font-bold text-white transition-opacity hover:bg-[#1E2E52] disabled:cursor-not-allowed disabled:opacity-45 sm:min-h-[38px]"
            >
              <Wallet className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
              <span>
                {isAnchoring
                  ? isHi
                    ? 'Polygon Amoy पर एंकर हो रहा है...'
                    : 'Anchoring on Amoy...'
                  : pickText(copy.anchorBtn, language)}
              </span>
            </button>

            <button
              type="button"
              disabled={!activeDigest || isVerifying}
              onClick={() => void handleVerify()}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-md border border-[#14213D] bg-white px-3.5 py-2 text-xs font-bold text-[#14213D] transition-colors hover:bg-[#F1ECE3] disabled:cursor-not-allowed disabled:opacity-45 sm:min-h-[38px]"
            >
              <ShieldCheck className="h-3.5 w-3.5 text-[#15803D]" aria-hidden="true" />
              <span>
                {isVerifying
                  ? isHi
                    ? 'सत्यापन जारी...'
                    : 'Verifying...'
                  : pickText(copy.verifyBtn, language)}
              </span>
            </button>
          </div>
        </div>

        {/* Optional Reference Digest / Tx Inputs for Tamper Verification */}
        <div className="no-print grid grid-cols-1 gap-2 rounded border border-[#D6CFC2] bg-[#FAF7F2] p-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor={`${sectionId}-expected-digest`}
              className="block font-mono text-[10px] font-semibold uppercase text-[#475569]"
            >
              {isHi
                ? 'तुलना हेतु मूल हैश (वैकल्पिक — बदलाव जाँच)'
                : 'Reference Anchored Digest (optional tamper check)'}
            </label>
            <input
              id={`${sectionId}-expected-digest`}
              type="text"
              value={expectedDigestInput}
              onChange={(e) => setExpectedDigestInput(e.target.value)}
              placeholder="0x..."
              className="mt-1 w-full rounded border border-[#D6CFC2] bg-white px-2.5 py-1 font-mono text-[11px] text-[#14213D]"
            />
          </div>
          <div>
            <label
              htmlFor={`${sectionId}-tx-hash`}
              className="block font-mono text-[10px] font-semibold uppercase text-[#475569]"
            >
              {isHi ? 'Amoy Tx Hash (वैकल्पिक)' : 'Reference Amoy Tx Hash (optional)'}
            </label>
            <input
              id={`${sectionId}-tx-hash`}
              type="text"
              value={txHashInput}
              onChange={(e) => setTxHashInput(e.target.value)}
              placeholder="0x..."
              className="mt-1 w-full rounded border border-[#D6CFC2] bg-white px-2.5 py-1 font-mono text-[11px] text-[#14213D]"
            />
          </div>
        </div>

        {/* Anchor Result Banner */}
        {anchorOutcome && (
          <div
            role="status"
            className={`space-y-2 rounded-md border p-3.5 ${
              anchorOutcome.anchored
                ? 'border-[#15803D]/45 bg-[#F0FDF4] text-[#14213D]'
                : 'border-[#B45309]/45 bg-[#FFFBEB] text-[#14213D]'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-bold">
                {anchorOutcome.anchored ? (
                  <CheckCircle2 className="h-4 w-4 text-[#15803D]" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-[#B45309]" aria-hidden="true" />
                )}
                <span>{pickText(anchorOutcome.message, language)}</span>
              </span>
              {anchorOutcome.blockNumber != null && (
                <span className="font-mono text-[10px] font-semibold text-[#475569]">
                  {isHi
                    ? `ब्लॉकचेन लेनदेन पुष्ट · Block #${anchorOutcome.blockNumber}`
                    : `Blockchain transaction confirmed · Block #${anchorOutcome.blockNumber}`}
                </span>
              )}
            </div>

            {anchorOutcome.txHash && (
              <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[11px]">
                <span className="break-all text-[#14213D]">Tx: {anchorOutcome.txHash}</span>
                <button
                  type="button"
                  onClick={() => void handleCopy(anchorOutcome.txHash!, 'tx')}
                  className="inline-flex min-h-[40px] items-center gap-1 rounded border border-[#D6CFC2] bg-white px-2.5 py-1 text-[10px] font-semibold text-[#14213D] sm:min-h-[28px] sm:px-2 sm:py-0.5"
                >
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>{copiedKind === 'tx' ? (isHi ? 'कॉपी हुआ' : 'Copied') : pickText(copy.copyTxBtn, language)}</span>
                </button>
                {validAnchorExplorer && (
                  <a
                    href={validAnchorExplorer}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-[40px] items-center gap-1 rounded border border-[#14213D]/30 bg-white px-2.5 py-1 text-[10px] font-semibold text-[#14213D] hover:underline sm:min-h-[28px] sm:px-2 sm:py-0.5"
                  >
                    <span>{pickText(copy.explorerLinkLabel, language)}</span>
                    <ExternalLink className="h-3 w-3" aria-hidden="true" />
                  </a>
                )}
              </div>
            )}
          </div>
        )}

        {/* Verification Outcome Banner */}
        {verifyOutcome && (
          <div
            role="status"
            data-verification-status={verifyOutcome.status}
            className={`space-y-1.5 rounded-md border p-3.5 ${
              verifyOutcome.status === 'VERIFIED'
                ? 'border-[#15803D]/50 bg-[#F0FDF4] text-[#14213D]'
                : verifyOutcome.status === 'MISMATCH'
                  ? 'border-[#B91C1C]/50 bg-[#FEF2F2] text-[#7F1D1D]'
                  : verifyOutcome.status === 'NOT_ANCHORED'
                    ? 'border-[#B45309]/50 bg-[#FFFBEB] text-[#14213D]'
                    : 'border-[#64748B]/45 bg-[#F8FAFC] text-[#334155]'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-bold">
                {verifyOutcome.status === 'VERIFIED' ? (
                  <CheckCircle2 className="h-4 w-4 text-[#15803D]" aria-hidden="true" />
                ) : verifyOutcome.status === 'MISMATCH' ? (
                  <XCircle className="h-4 w-4 text-[#B91C1C]" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="h-4 w-4 text-[#B45309]" aria-hidden="true" />
                )}
                <span>{pickText(verifyOutcome.headline, language)}</span>
              </div>
              <span className="rounded border border-current/25 bg-white px-2 py-0.5 font-mono text-[10px] font-bold">
                {pickText(copy.statusLabels[verifyOutcome.status], language)}
              </span>
            </div>
            <p className="text-xs leading-relaxed">{pickText(verifyOutcome.explanation, language)}</p>
            {validVerifyExplorer && (
              <p className="pt-1 font-mono text-[10.5px]">
                <a
                  href={validVerifyExplorer}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-semibold underline"
                >
                  <span>{pickText(copy.explorerLinkLabel, language)}</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </a>
              </p>
            )}
          </div>
        )}

        {/* Saved / Cross-Device v2 Evidence Bundle Verifier */}
        <div className="no-print space-y-2.5 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="font-mono text-[10.5px] font-bold uppercase tracking-wider text-[#14213D]">
                {isHi
                  ? 'सहेजा गया / क्रॉस-डिवाइस निजी v2 बंडल (.json) सत्यापित करें'
                  : 'Verify Saved / Cross-Device Private v2 Bundle (.json)'}
              </p>
              <p className="mt-0.5 text-[11px] text-[#475569]">
                {isHi
                  ? 'आपकी गुप्त commitmentKey केवल आपके ब्राउज़र में रहती है — ऑन-चेन जांच हेतु केवल 32-बाइट anchorDigest भेजा जाता है।'
                  : 'Your private commitmentKey never leaves your browser; only the derived 32-byte anchorDigest is queried against Polygon Amoy.'}
              </p>
            </div>
            <div>
              <input
                ref={fileInputRef}
                type="file"
                accept="application/json,.json"
                onChange={(e) => void handleBundleFileUpload(e)}
                className="hidden"
                data-testid="upload-v2-bundle-input"
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex min-h-[42px] items-center gap-1.5 rounded border border-[#14213D] bg-white px-3 py-1.5 text-[11px] font-bold text-[#14213D] hover:bg-[#F3EEE4] sm:min-h-[34px]"
              >
                <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{isHi ? 'JSON बंडल अपलोड करें' : 'Load .json Bundle File'}</span>
              </button>
            </div>
          </div>

          <textarea
            rows={3}
            value={bundleJsonInput}
            onChange={(e) => setBundleJsonInput(e.target.value)}
            placeholder={
              isHi
                ? 'या पहले से डाउनलोड किए गए v2 बंडल JSON को यहाँ पेस्ट करें...'
                : 'Or paste exported scam-kavach v2 bundle JSON here to verify integrity...'
            }
            className="w-full rounded border border-[#D6CFC2] bg-white p-2 font-mono text-[10.5px] text-[#14213D]"
          />

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              type="text"
              value={bundleCandidateUrls}
              onChange={(e) => setBundleCandidateUrls(e.target.value)}
              placeholder={
                isHi
                  ? 'वैकल्पिक क्रॉस-डिवाइस जांच: मूल URL(s) यहाँ लिखें...'
                  : 'Optional cross-device check: candidate URL(s) from saved report'
              }
              className="rounded border border-[#D6CFC2] bg-white px-2.5 py-1.5 font-mono text-[10.5px] text-[#14213D]"
            />
            <input
              type="text"
              value={bundleCandidateDraft}
              onChange={(e) => setBundleCandidateDraft(e.target.value)}
              placeholder={
                isHi
                  ? 'वैकल्पिक क्रॉस-डिवाइस जांच: सहेजा गया शिकायत मसौदा यहाँ लिखें...'
                  : 'Optional cross-device check: saved complaint draft text'
              }
              className="rounded border border-[#D6CFC2] bg-white px-2.5 py-1.5 text-[10.5px] text-[#14213D]"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!bundleJsonInput.trim() || isVerifyingBundle}
              onClick={() => void handleVerifyExternalBundle()}
              className="inline-flex min-h-[42px] items-center gap-1.5 rounded bg-[#14213D] px-3 py-1.5 text-[11px] font-bold text-white disabled:cursor-not-allowed disabled:opacity-45 sm:min-h-[34px]"
            >
              <ShieldCheck className="h-3.5 w-3.5 text-[#FCD34D]" aria-hidden="true" />
              <span>{pickText(copy.verifyUploadedBundleBtn, language)}</span>
            </button>
          </div>

          {bundleError && (
            <p className="rounded border border-[#B91C1C]/40 bg-[#FEF2F2] p-2.5 text-[11px] font-semibold text-[#B91C1C]">
              {bundleError}
            </p>
          )}

          {bundleIntegrityOutcome && (
            <div
              data-testid="v2-bundle-verify-result"
              className={`space-y-1.5 rounded border p-3 text-[11px] ${
                bundleIntegrityOutcome.check.matched
                  ? 'border-[#15803D]/50 bg-[#F0FDF4] text-[#14213D]'
                  : 'border-[#B91C1C]/50 bg-[#FEF2F2] text-[#7F1D1D]'
              }`}
            >
              <p className="font-bold">
                {bundleIntegrityOutcome.check.matched
                  ? isHi
                    ? '1) साक्ष्य अखंडता सत्यापित (Off-Chain HMAC Match)'
                    : bundleIntegrityOutcome.check.verificationScope === 'redacted_proof_and_metadata'
                      ? '1) Evidence integrity verified (off-chain v2 HMAC matches proof envelope & metadata)'
                      : '1) Evidence integrity verified (off-chain v2 HMAC matches full snapshot)'
                  : isHi
                    ? `1) मेल नहीं खाया (MISMATCH): बंडल डेटा बदला गया है (${bundleIntegrityOutcome.check.mismatchedSections.join(', ')})`
                    : `1) MISMATCH: Saved evidence tampered or inconsistent (${bundleIntegrityOutcome.check.mismatchedSections.join(', ')})`}
              </p>
              {bundleIntegrityOutcome.check.candidateUrlsMatched != null && (
                <p>
                  {isHi
                    ? `वैकल्पिक URL कमिटमेंट जांच: ${bundleIntegrityOutcome.check.candidateUrlsMatched ? 'मेल खाया' : 'मेल नहीं खाया (MISMATCH)'}`
                    : `Candidate URLs commitment check: ${bundleIntegrityOutcome.check.candidateUrlsMatched ? 'MATCHED' : 'MISMATCH'}`}
                </p>
              )}
              {bundleIntegrityOutcome.check.candidateDraftMatched != null && (
                <p>
                  {isHi
                    ? `वैकल्पिक शिकायत मसौदा जांच: ${bundleIntegrityOutcome.check.candidateDraftMatched ? 'मेल खाया' : 'मेल नहीं खाया (MISMATCH)'}`
                    : `Candidate complaint draft commitment check: ${bundleIntegrityOutcome.check.candidateDraftMatched ? 'MATCHED' : 'MISMATCH'}`}
                </p>
              )}
              <p>
                {isHi
                  ? '2) सामग्री की सत्यता प्रमाणित नहीं है: क्रिप्टोग्राफ़िक हैश केवल डेटा न बदलने और समय की पुष्टि करता है।'
                  : '2) Evidence content authenticity not proven: cryptography verifies byte integrity and timestamp ordering, not truth of third-party claims.'}
              </p>
              {bundleIntegrityOutcome.onChainOutcome ? (
                <p>
                  {isHi
                    ? `3) ऑन-चेन स्थिति (${bundleIntegrityOutcome.onChainOutcome.status}): ${bundleIntegrityOutcome.onChainOutcome.explanation.hi}`
                    : `3) On-chain status (${bundleIntegrityOutcome.onChainOutcome.status}): ${bundleIntegrityOutcome.onChainOutcome.explanation.en}`}
                </p>
              ) : (
                bundleIntegrityOutcome.check.matched && (
                  <p>
                    {isHi
                      ? '3) सत्यापन अनुपलब्ध: RPC/वॉलेट से ब्लॉकचेन स्थिति प्राप्त नहीं हो सकी।'
                      : '3) Verification unavailable: could not query Polygon Amoy on-chain registry.'}
                  </p>
                )
              )}
            </div>
          )}
        </div>

        {/* Integrity vs Truth Caveat */}
        <p className="rounded border border-[#D6CFC2] bg-[#FAF7F2] px-3 py-2 text-[11px] leading-relaxed text-[#475569]">
          {pickText(statusInfo?.integrityDisclaimer ?? {
            en: 'Blockchain verification proves timestamped cryptographic digest integrity only — it does not prove whether scam allegations are factually true.',
            hi: 'ब्लॉकचेन सत्यापन केवल रिपोर्ट के क्रिप्टोग्राफ़िक हैश और समय की अखंडता साबित करता है—यह आरोपों के सत्य होने का प्रमाण नहीं है।',
          }, language)}
        </p>
      </div>
    </section>
  );
};
