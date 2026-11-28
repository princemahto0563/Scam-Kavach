import type { Language } from '../types/scan';

export const translations = {
  brand: {
    name: 'SCAM KAVACH',
    tagline: {
      en: 'Pehle Jaanch. Phir Vishwas.',
      hi: 'पहले जाँच। फिर विश्वास।',
    },
    subBadge: {
      en: 'SW-16 Digital Safety Desk',
      hi: 'SW-16 डिजिटल सुरक्षा डेस्क',
    },
  },
  nav: {
    workspaceLabel: { en: 'Workspace', hi: 'कार्यक्षेत्र' },
    analyze: { en: 'Analyze', hi: 'संदेश जाँचें' },
    report: { en: 'Investigation Report', hi: 'जाँच रिपोर्ट' },
    history: { en: 'Scan History', hi: 'स्कैन इतिहास' },
    featurePhone: { en: 'Feature Phone Protection', hi: 'फीचर फ़ोन सुरक्षा' },
    learn: { en: 'Learn & Safety', hi: 'जागरूकता और सुरक्षा' },
    reliability: { en: 'How Reliable Is This?', hi: 'यह कितना भरोसेमंद है?' },
    mobileReport: { en: 'Report', hi: 'रिपोर्ट' },
    mobileHistory: { en: 'History', hi: 'इतिहास' },
    mobileFeaturePhone: { en: 'Keypad', hi: 'कीपैड' },
    mobileLearn: { en: 'Learn', hi: 'जागरूकता' },
    mobileReliability: { en: 'Reliability', hi: 'भरोसा' },
    activeScanTag: { en: 'Active', hi: 'सक्रिय' },
    sidebarSafetyTitle: { en: 'Zero-Fetch Protection', hi: 'जीरो-फ़ेच सुरक्षा' },
    sidebarSafetyNote: {
      en: 'Submitted URLs are inspected strictly as text and are never opened or loaded in the browser.',
      hi: 'यहाँ डाले गए किसी भी लिंक को केवल टेक्स्ट के रूप में परखा जाता है; ब्राउज़र में कभी खोला नहीं जाता।',
    },
  },
  hero: {
    eyebrow: {
      en: 'TEACHER-STYLE RED-PEN MESSAGE INSPECTOR',
      hi: 'अध्यापक की लाल कलम जैसी संदेश जाँच प्रणाली',
    },
    headline: {
      en: 'Is this message genuine or a scam?',
      hi: 'क्या यह संदेश असली है या स्कैम?',
    },
    supporting: {
      en: 'Paste a suspicious message or link. SCAM KAVACH highlights where the warning signs appear and explains why.',
      hi: 'कोई भी संदिग्ध संदेश या लिंक यहाँ पेस्ट करें। SCAM KAVACH आपको लाल निशान लगाकर दिखाएगा कि संदेह कहाँ और क्यों है।',
    },
    textareaLabel: {
      en: 'Suspicious SMS, WhatsApp text, or URL',
      hi: 'संदिग्ध SMS, व्हाट्सऐप संदेश या लिंक (URL)',
    },
    textareaPlaceholder: {
      en: 'Paste a suspicious SMS, WhatsApp forward, or link here (for example: "Your SBI YONO KYC is suspended...")',
      hi: 'यहाँ कोई संदिग्ध SMS, व्हाट्सऐप संदेश या लिंक पेस्ट करें (उदाहरण: "आपका केवाईसी बंद होने वाला है...")',
    },
    pasteBtn: { en: 'Paste', hi: 'पेस्ट करें' },
    clearBtn: { en: 'Clear', hi: 'साफ़ करें' },
    analyzeBtn: { en: 'Analyze Message', hi: 'संदेश जाँचें' },
    analyzingBtn: { en: 'Inspecting...', hi: 'जाँच जारी है...' },
    charCount: { en: 'characters', hi: 'अक्षर' },
    shortcutHint: { en: 'Ctrl / Cmd + Enter to analyze', hi: 'जाँच के लिए Ctrl / Cmd + Enter दबाएँ' },
    sampleHeading: {
      en: 'Try a synthetic scam sample for live demonstration:',
      hi: 'लाइव डेमो के लिए एक नकली (सिंथेटिक) स्कैम उदाहरण चुनें:',
    },
    inputTypes: {
      empty: { en: 'Waiting for input', hi: 'संदेश की प्रतीक्षा' },
      url: { en: 'URL Only', hi: 'केवल लिंक (URL)' },
      message: { en: 'Text Message', hi: 'टेक्स्ट संदेश' },
      mixed: { en: 'Message + Link', hi: 'संदेश + लिंक' },
    },
    errors: {
      emptyInput: {
        en: 'Please paste a message or link, or choose one of the sample scams below to begin.',
        hi: 'कृपया जाँच शुरू करने के लिए कोई संदेश या लिंक पेस्ट करें, या नीचे दिए गए उदाहरणों में से एक चुनें।',
      },
      tooShort: {
        en: 'This input is too short. Please paste a complete message or a valid link for inspection.',
        hi: 'यह इनपुट बहुत छोटा है। सटीक जाँच के लिए कृपया पूरा संदेश या लिंक डालें।',
      },
      clipboardBlocked: {
        en: 'Clipboard access was blocked by your browser. Please paste manually using Ctrl+V or Cmd+V.',
        hi: 'ब्राउज़र ने क्लिपबोर्ड की अनुमति रोकी है। कृपया Ctrl+V या Cmd+V से पेस्ट करें।',
      },
    },
    ocr: {
      sectionTitle: {
        en: 'Screenshot & QR Code Scanner',
        hi: 'स्क्रीनशॉट और QR कोड स्कैनर',
      },
      sectionSubtitle: {
        en: 'Upload a WhatsApp, SMS, email, or payment screenshot (PNG/JPG/JPEG, max 5 MB). Images stay in memory only and extracted links are never opened automatically.',
        hi: 'व्हाट्सऐप, SMS, ईमेल या पेमेंट स्क्रीनशॉट (PNG/JPG/JPEG, अधिकतम 5 MB) अपलोड करें। छवि कहीं सहेजी नहीं जाती और कोई भी लिंक अपने-आप नहीं खुलता।',
      },
      quickJumpBtn: { en: 'Scan Screenshot / QR', hi: 'स्क्रीनशॉट / QR जाँचें' },
      dropPrompt: {
        en: 'Drop a PNG, JPG, or JPEG screenshot here, or choose a file',
        hi: 'यहाँ PNG, JPG या JPEG स्क्रीनशॉट छोड़ें या फ़ाइल चुनें',
      },
      chooseFileBtn: { en: 'Choose Screenshot', hi: 'स्क्रीनशॉट चुनें' },
      clearImageBtn: { en: 'Remove Image', hi: 'छवि हटाएँ' },
      langModeLabel: { en: 'OCR Languages', hi: 'OCR भाषा' },
      extractingState: {
        en: 'Reading text & scanning QR codes safely in memory...',
        hi: 'छवि से टेक्स्ट पढ़ा जा रहा है और QR कोड जाँचा जा रहा है...',
      },
      previewTitle: { en: 'Uploaded Screenshot Preview', hi: 'अपलोड किए गए स्क्रीनशॉट का पूर्वावलोकन' },
      editorLabel: {
        en: 'Extracted Text (Review & Edit Before Analysis)',
        hi: 'निकाला गया टेक्स्ट (जाँच से पहले समीक्षा और सुधार करें)',
      },
      editorPlaceholder: {
        en: 'Extracted screenshot text will appear here. Review carefully before clicking Analyze.',
        hi: 'स्क्रीनशॉट से निकाला गया टेक्स्ट यहाँ दिखाई देगा। विश्लेषण से पहले इसे जांच लें।',
      },
      analyzeExtractedBtn: {
        en: 'Analyze Extracted Text',
        hi: 'निकाले गए टेक्स्ट की जाँच करें',
      },
      analyzeQrUrlBtn: {
        en: 'Analyze QR Payload',
        hi: 'QR सामग्री की जाँच करें',
      },
      analyzeUrlBtn: { en: 'Analyze URL', hi: 'लिंक जाँचें' },
      qrHeading: { en: 'Decoded QR Code Payloads (Plain Text)', hi: 'डिकोड किए गए QR कोड परिणाम' },
      paymentQrBadge: {
        en: 'UPI PAYMENT QR · SENSITIVE',
        hi: 'UPI भुगतान QR · संवेदनशील',
      },
      urlsHeading: { en: 'Detected URLs', hi: 'मिले हुए लिंक (URL)' },
      upiHeading: { en: 'Detected UPI IDs', hi: 'मिली हुई UPI आईडी' },
      phonesHeading: { en: 'Masked Phone Patterns', hi: 'मास्क किए गए फ़ोन नंबर' },
      noEntitiesFound: {
        en: 'No explicit URL, UPI handle, phone pattern, or QR code was decoded from this image.',
        hi: 'इस छवि में कोई स्पष्ट लिंक, UPI आईडी, फ़ोन नंबर या QR कोड नहीं मिला।',
      },
      confidenceLabel: {
        en: 'OCR confidence',
        hi: 'OCR सटीकता',
      },
      lowConfidenceHint: {
        en: 'Low OCR confidence detected — check poster numbers & Hindi text above before running analysis.',
        hi: 'OCR सटीकता कम है — जाँच चलाने से पहले ऊपर दिए नंबर और हिंदी टेक्स्ट ज़रूर जांच लें।',
      },
      qrStatusDecoded: {
        en: 'QR Decoded',
        hi: 'QR डिकोड हुआ',
      },
      qrStatusNotDetected: {
        en: 'No QR Detected',
        hi: 'कोई QR कोड नहीं मिला',
      },
      qrStatusUnreadable: {
        en: 'QR code could not be decoded',
        hi: 'QR कोड डिकोड नहीं हो सका',
      },
      qrDomainLabel: {
        en: 'Extracted domain',
        hi: 'निकाला गया डोमेन',
      },
      privacyNote: {
        en: 'Privacy Active: Screenshots are discarded immediately after extraction; QR links are never fetched or opened automatically.',
        hi: 'गोपनीयता सुरक्षित: पाठ निकालने के तुरंत बाद स्क्रीनशॉट हटा दिया जाता है; QR के लिंक कभी अपने-आप नहीं खोले जाते।',
      },
      fileTooLarge: {
        en: 'Selected image exceeds the 5 MB maximum upload limit.',
        hi: 'चयनित छवि 5 MB की अधिकतम सीमा से बड़ी है।',
      },
      invalidFileType: {
        en: 'Only PNG, JPG, and JPEG screenshots are supported.',
        hi: 'केवल PNG, JPG या JPEG स्क्रीनशॉट ही समर्थित हैं।',
      },
      backendRequiredError: {
        en: 'Screenshot OCR & QR extraction requires the FastAPI backend to be running.',
        hi: 'स्क्रीनशॉट OCR और QR स्कैन के लिए FastAPI बैकएंड का सक्रिय होना आवश्यक है।',
      },
    },
    deskCard: {
      title: { en: 'How SCAM KAVACH Checks Messages', hi: 'SCAM KAVACH संदेश कैसे जाँचता है' },
      activeScanTitle: { en: 'Latest Inspection Ready', hi: 'ताज़ा जाँच रिपोर्ट तैयार है' },
      viewReportBtn: { en: 'Open Investigation Report', hi: 'पूरी जाँच रिपोर्ट देखें' },
      points: [
        {
          title: { en: '1. Red-Pen Phrase Marking', hi: '1. लाल कलम से संदिग्ध हिस्से चिह्नित करना' },
          desc: {
            en: 'Flags urgent deadlines, OTP/PIN demands, advance fees, and impersonation cues inline.',
            hi: 'जल्दबाजी, OTP/PIN की मांग, अग्रिम शुल्क और नकली पहचान जैसे संकेतों को तुरंत रेखांकित करता है।',
          },
        },
        {
          title: { en: '2. URL & Domain Decomposition', hi: '2. लिंक (URL) और डोमेन की पड़ताल' },
          desc: {
            en: 'Breaks links into scheme, subdomain, root domain, TLD, and path—comparing look-alikes against official portals.',
            hi: 'लिंक के प्रोटोकॉल, सबडोमेन, मुख्य डोमेन और एक्सटेंशन को अलग कर नकली बनाम असली साइट दिखाता है।',
          },
        },
        {
          title: { en: '3. Plain-Language Safety Steps', hi: '3. सरल भाषा में बचाव के कदम' },
          desc: {
            en: 'Explains the potential impact and provides verified Indian cyber reporting channels (1930 & Chakshu).',
            hi: 'संभावित नुकसान समझाता है और 1930 व संचार साथी (चक्षु) जैसे आधिकारिक रिपोर्टिंग विकल्प देता है।',
          },
        },
      ],
    },
  },
  stepper: {
    title: {
      en: 'Investigation Pipeline',
      hi: 'जाँच प्रक्रिया',
    },
    notice: {
      en: 'Zero-fetch inspection: URL & language rules run alongside FastAPI ML classifiers when connected, without ever opening links.',
      hi: 'जीरो-फ़ेच प्रक्रिया: किसी भी लिंक को खोले बिना डोमेन व भाषा के नियम FastAPI ML मॉडल के साथ चलते हैं।',
    },
    coldStartHint: {
      en: 'Backend server may be waking from free-tier sleep — this first check can take 30–60 seconds. Please wait rather than assuming the message is safe.',
      hi: 'बैकएंड सर्वर फ़्री-टियर स्लीप से जाग रहा हो सकता है — पहली जाँच में 30–60 सेकंड लग सकते हैं। कृपया प्रतीक्षा करें और अधूरी जाँच को सुरक्षित न मानें।',
    },
    stages: {
      domain: { en: 'Domain Check', hi: 'डोमेन जाँच' },
      language: { en: 'Suspicious Language', hi: 'संदिग्ध भाषा' },
      ml: { en: 'ML Classification', hi: 'ML वर्गीकरण' },
    },
  },
  backendStatus: {
    onlineTag: {
      en: 'FastAPI + ML Connected',
      hi: 'FastAPI + ML सक्रिय',
    },
    checkingTag: {
      en: 'Checking Backend...',
      hi: 'बैकएंड जाँच...',
    },
    offlineChip: {
      en: 'Offline Fallback',
      hi: 'ऑफ़लाइन फ़ॉलबैक',
    },
    coldStartWaitHint: {
      en: 'Server may be waking from Render Free inactivity sleep (~30–60s). Please wait—never assume unverified content is safe.',
      hi: 'सर्वर फ़्री-टियर स्लीप से जाग रहा हो सकता है (~30–60 सेकंड)। कृपया प्रतीक्षा करें—असत्यापित सामग्री को सुरक्षित न मानें।',
    },
    wakingTitle: {
      en: 'Connecting to Hosted Backend (Cold Start May Take 30–60s)...',
      hi: 'होस्ट किए गए बैकएंड से जुड़ रहे हैं (स्लीप से जागने में 30–60 सेकंड लग सकते हैं)...',
    },
    wakingBody: {
      en: 'On free cloud hosting, an idle backend sleeps between visits. Do not treat unverified links as SAFE while the backend starts up.',
      hi: 'फ़्री क्लाउड होस्टिंग पर निष्क्रिय सर्वर कुछ समय बाद स्लीप मोड में चला जाता है। बैकएंड चालू होने तक किसी भी असत्यापित लिंक को सुरक्षित न मानें।',
    },
    sqliteDegradedTitle: {
      en: 'Temporary History Storage Unavailable (SQLite Offline)',
      hi: 'अस्थायी इतिहास संग्रह अनुपलब्ध (SQLite ऑफ़लाइन)',
    },
    sqliteDegradedBody: {
      en: 'Rule and ML analysis still run, while session history saving is currently unavailable on the server. Never assume failed history requests mean a message is safe.',
      hi: 'नियम और ML जाँच अभी भी सक्रिय हैं, लेकिन सर्वर पर सत्र इतिहास सहेजना फ़िलहाल उपलब्ध नहीं है। इतिहास त्रुटि का अर्थ सुरक्षित होना नहीं है।',
    },
    offlineTitle: {
      en: 'Backend API Unavailable — Using Local Fallback Rules (Never Assume Safe)',
      hi: 'बैकएंड API उपलब्ध नहीं — स्थानीय नियम फ़ॉलबैक सक्रिय (सुरक्षित न मानें)',
    },
    offlineBody: {
      en: 'Could not reach the FastAPI server or its history store timed out. Browser rules ran locally, while ML verification remained inactive. Never interpret a timeout, error, or offline scan as SAFE.',
      hi: 'FastAPI सर्वर से संपर्क नहीं हो सका या अनुरोध समय-सीमा से बाहर हो गया। ब्राउज़र नियम स्थानीय रूप से चले, लेकिन ML सत्यापन नहीं चल सका। किसी भी त्रुटि या ऑफ़लाइन जाँच को सुरक्षित न मानें।',
    },
    retryBtn: { en: 'Retry Connection', hi: 'कनेक्शन पुनः जांचें' },
    retryingBtn: { en: 'Checking...', hi: 'जाँच जारी...' },
    rerunLiveBtn: { en: 'Re-run via Backend', hi: 'बैकएंड से पुनः जांचें' },
    fallbackStamp: { en: 'LOCAL FALLBACK ONLY', hi: 'केवल स्थानीय फ़ॉलबैक' },
    backendStamp: { en: 'FASTAPI + SQLITE VERIFIED', hi: 'FastAPI + SQLITE सत्यापित' },
  },
  investigation: {
    sectionTitle: { en: 'Investigation Report', hi: 'जाँच रिपोर्ट' },
    sectionSubtitle: {
      en: 'Structured answer-sheet review showing overall verdict, inline red-pen highlights, URL anatomy, rule breakdown, and safety steps.',
      hi: 'निर्णय, लाल कलम टिप्पणियाँ, लिंक संरचना, नियम विश्लेषण और अगले सुरक्षा कदमों की संपूर्ण रिपोर्ट।',
    },
    backToAnalyzeBtn: { en: 'Edit / Analyze Another', hi: 'संदेश बदलें / नई जाँच करें' },
    goToAnalyzeBtn: { en: 'Go to Analyze', hi: 'जाँच पृष्ठ पर जाएं' },
    zeroFetchBadge: {
      en: 'Zero-Fetch Safe: Submitted links are never opened or loaded',
      hi: 'पूर्णतः सुरक्षित: कोई भी संदिग्ध लिंक खोला या लोड नहीं किया गया है',
    },
    sheetHeader: {
      en: 'Checked Message Sheet',
      hi: 'जाँचा गया संदेश पत्र',
    },
    senderCaption: {
      en: 'Received Message Preview',
      hi: 'प्राप्त संदेश का पूर्वावलोकन',
    },
    tapHint: {
      en: 'Click or tap any brick-red underlined phrase to open the margin note.',
      hi: 'टिप्पणी देखने के लिए किसी भी लाल रेखांकित वाक्य पर क्लिक या टैप करें।',
    },
    cleanMessageNote: {
      en: 'No red-pen scam phrases were underlined in this message.',
      hi: 'इस संदेश में कोई भी संदिग्ध वाक्यांश लाल कलम से चिह्नित नहीं हुआ।',
    },
    inspector: {
      title: { en: 'Red-Pen Margin Note', hi: 'लाल कलम टिप्पणी' },
      emptyTitle: {
        en: 'Select a marked phrase',
        hi: 'कोई चिह्नित हिस्सा चुनें',
      },
      emptyBody: {
        en: 'Tap any numbered brick-red phrase on the checked sheet to inspect why it was flagged and what to do.',
        hi: 'क्यों और क्या खतरा है यह जानने के लिए संदेश में लाल रंग से चिह्नित किसी भी नंबर पर टैप करें।',
      },
      phrase: { en: 'Detected Phrase', hi: 'पहचाना गया वाक्यांश' },
      category: { en: 'Category', hi: 'श्रेणी' },
      why: { en: 'Why It Is Suspicious', hi: 'यह संदिग्ध क्यों है' },
      impact: { en: 'Potential Impact', hi: 'संभावित नुकसान' },
      action: { en: 'Recommended Action', hi: 'सुझाया गया कदम' },
      prevMark: { en: 'Previous Mark', hi: 'पिछला निशान' },
      nextMark: { en: 'Next Mark', hi: 'अगला निशान' },
      close: { en: 'Close', hi: 'बंद करें' },
    },
    emptyWorkspace: {
      title: {
        en: 'No active investigation report yet',
        hi: 'अभी कोई सक्रिय जाँच रिपोर्ट उपलब्ध नहीं है',
      },
      body: {
        en: 'Paste a suspicious SMS, WhatsApp forward, or URL in the Analyze section—or select one of the synthetic Indian scam samples—to generate an interactive red-pen report.',
        hi: 'जाँच रिपोर्ट देखने के लिए "संदेश जाँचें" अनुभाग में कोई संदिग्ध संदेश या लिंक डालें, या सिंथेटिक स्कैम उदाहरणों में से एक चुनें।',
      },
    },
  },
  verdict: {
    riskScoreLabel: { en: 'Heuristic Risk Score', hi: 'अनुमानित नियम स्कोर' },
    severityLabel: { en: 'Severity Level', hi: 'जोखिम गंभीरता स्तर' },
    severityGuidanceLabel: { en: 'Recommended Action', hi: 'सुझाया गया कदम' },
    severityOverrideBadge: { en: 'High-Risk Rule Override', hi: 'उच्च-जोखिम नियम ओवरराइड' },
    scoreMethodHint: {
      en: 'Rule-based heuristic score (not a scam probability; max 96)',
      hi: 'नियम-आधारित अनुमानित स्कोर (संभावना प्रतिशत नहीं; अधिकतम 96)',
    },
    signalsHeading: { en: 'Supporting Signals', hi: 'प्रमुख संकेत' },
    unverifiedOffline: { en: 'UNVERIFIED · OFFLINE', hi: 'असत्यापित · ऑफ़लाइन' },
    mixedEvidenceStamp: { en: 'MIXED EVIDENCE · VERIFY', hi: 'मिश्रित संकेत · पुष्टि करें' },
    mixedEvidenceBanner: {
      en: 'MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED',
      hi: 'मिश्रित संकेत — आगे की पुष्टि आवश्यक है',
    },
    offlineSafeWarning: {
      en: 'Backend offline or unreachable: live rules, ML models, and reputation checks did not run. Never treat an unverified result as SAFE.',
      hi: 'बैकएंड ऑफ़लाइन या अनुपलब्ध है: लाइव नियम, ML मॉडल और डोमेन जाँच नहीं चल सकी। अपरीक्षित परिणाम को कभी सुरक्षित (SAFE) न मानें।',
    },
    labels: {
      SAFE: { en: 'SAFE', hi: 'कम संकेत (SAFE)' },
      SUSPICIOUS: { en: 'SUSPICIOUS', hi: 'संदिग्ध (SUSPICIOUS)' },
      DANGEROUS: { en: 'DANGEROUS', hi: 'खतरनाक (DANGEROUS)' },
    },
  },
  urlAnatomy: {
    title: { en: 'URL Anatomy & Look-Alike Comparison', hi: 'लिंक (URL) की संरचना और नकली डोमेन तुलना' },
    noUrl: {
      en: 'No web link (URL) was found in this text. Detection relied on message language rules.',
      hi: 'इस संदेश में कोई वेब लिंक (URL) नहीं मिला। जाँच केवल भाषा के नियमों पर आधारित है।',
    },
    nonClickableNotice: {
      en: 'Shown as plain monospace text — never clickable for your safety.',
      hi: 'सुरक्षा के लिए लिंक को क्लिक करने योग्य नहीं रखा गया है।',
    },
    parts: {
      scheme: { en: 'Scheme', hi: 'प्रोटोकॉल (Scheme)' },
      subdomain: { en: 'Subdomain', hi: 'सबडोमेन' },
      domain: { en: 'Registered Domain', hi: 'मुख्य डोमेन' },
      tld: { en: 'TLD', hi: 'डोमेन एक्सटेंशन (TLD)' },
      path: { en: 'Path', hi: 'पाथ (Path)' },
      params: { en: 'Suspicious Parameters', hi: 'संदिग्ध पैरामीटर' },
    },
    comparisonTitle: {
      en: 'Look-Alike vs. Official Domain',
      hi: 'नकली बनाम असली आधिकारिक डोमेन',
    },
    inspectedLabel: { en: 'Found in message', hi: 'संदेश में मिला डोमेन' },
    officialLabel: { en: 'Genuine official domain', hi: 'असली आधिकारिक डोमेन' },
    noneValue: { en: 'None', hi: 'कोई नहीं' },
    domainIntel: {
      heading: {
        en: 'Domain Age & Look-Alike Intelligence (Opt-In)',
        hi: 'डोमेन आयु और नकली नाम विश्लेषण (वैकल्पिक जाँच)',
      },
      optInDisclosure: {
        en: 'Queries trusted RDAP registry servers only—never opens or fetches the suspicious website.',
        hi: 'केवल सत्यापित RDAP रजिस्ट्री से पंजीकरण तिथि जाँचता है—संदिग्ध वेबसाइट कभी नहीं खोली जाती।',
      },
      checkBtn: {
        en: 'Check Domain Age & Similarity',
        hi: 'डोमेन आयु व समानता जांचें',
      },
      recheckBtn: { en: 'Refresh Check', hi: 'पुनः जांचें' },
      checkingBtn: { en: 'Checking RDAP...', hi: 'RDAP जाँच जारी...' },
      ipNotApplicable: {
        en: 'Raw IP address — domain registration dates apply only to domain names.',
        hi: 'यह सीधा IP पता है — डोमेन पंजीकरण आयु केवल डोमेन नामों पर लागू होती है।',
      },
      rdapTitle: { en: 'RDAP Registration Age', hi: 'RDAP पंजीकरण आयु' },
      newlyRegisteredBadge: {
        en: 'Newly Registered (< 30 days)',
        hi: 'नया पंजीकृत (< 30 दिन)',
      },
      ageUnavailableBadge: {
        en: 'Domain age unavailable',
        hi: 'डोमेन आयु उपलब्ध नहीं है',
      },
      ageRecordedBadge: {
        en: 'Registration age found',
        hi: 'पंजीकरण आयु प्राप्त',
      },
      createdLabel: { en: 'Registered On', hi: 'पंजीकरण तिथि' },
      ageDaysLabel: { en: 'Estimated Age', hi: 'अनुमानित आयु' },
      daysUnit: { en: 'days', hi: 'दिन' },
      registrarLabel: { en: 'Registrar', hi: 'रजिस्ट्रार' },
      registryLabel: { en: 'RDAP Source', hi: 'RDAP स्रोत' },
      lastCheckedLabel: { en: 'Checked', hi: 'जाँच समय' },
      cachedTag: { en: 'Cached', hi: 'कैश से' },
      liveTag: { en: 'Live RDAP', hi: 'लाइव RDAP' },
      lookalikeTitle: {
        en: 'Character-Level Look-Alike Comparison',
        hi: 'अक्षर-स्तरीय नकली डोमेन तुलना',
      },
      suspiciousRowLabel: { en: 'Suspicious', hi: 'संदिग्ध' },
      officialRowLabel: { en: 'Official', hi: 'आधिकारिक' },
      punycodeBadge: {
        en: 'Punycode / Homograph Alert',
        hi: 'प्यूनीकोड / नकली अक्षर चेतावनी',
      },
      decodedLabel: { en: 'Decoded Unicode', hi: 'यूनिकोड रूप' },
      diffLegend: {
        equal: { en: 'Match', hi: 'समान' },
        inserted: { en: 'Inserted', hi: 'जोड़ा गया' },
        substituted: { en: 'Substituted', hi: 'बदला गया' },
        missing: { en: 'Missing', hi: 'गायब अक्षर' },
        reordered: { en: 'Reordered', hi: 'क्रम बदला' },
        homograph: { en: 'Homograph', hi: 'नकली अक्षर' },
      },
      offlineError: {
        en: 'Domain age unavailable: backend API could not be reached. Never interpret missing data as safe.',
        hi: 'डोमेन आयु उपलब्ध नहीं है: बैकएंड सर्वर से संपर्क नहीं हो सका। जानकारी न मिलने को सुरक्षित न मानें।',
      },
    },
    sandbox: {
      heading: {
        en: 'Safe Sandbox Preview (Static HTML Only)',
        hi: 'सुरक्षित सैंडबॉक्स पूर्वावलोकन (केवल स्टैटिक HTML)',
      },
      disclosure: {
        en: 'Reads limited static HTML text via SSRF-hardened DNS-pinned fetch on explicit request only. Never opens the site in a browser or executes scripts, CSS, images, or frames.',
        hi: 'केवल आपके अनुरोध पर SSRF-सुरक्षित और DNS-पिन किए गए सर्वर से सीमित स्टैटिक HTML टेक्स्ट पढ़ता है। वेबसाइट कभी ब्राउज़र में नहीं खुलती और कोई स्क्रिप्ट, CSS या फ़ोटो नहीं चलती।',
      },
      policyBadge: {
        en: 'Static inspection only — scripts and interactive content were not executed.',
        hi: 'केवल स्थिर (स्टैटिक) जाँच — कोई भी स्क्रिप्ट, मीडिया या इंटरैक्टिव सामग्री नहीं चलाई गई।',
      },
      inspectBtn: {
        en: 'Inspect Static Page',
        hi: 'स्टैटिक पेज जाँचें',
      },
      reinspectBtn: {
        en: 'Re-inspect Static Page',
        hi: 'पुनः स्टैटिक जाँच करें',
      },
      loadingBtn: {
        en: 'Inspecting safely...',
        hi: 'सुरक्षित जाँच जारी...',
      },
      blockedBannerTitle: {
        en: 'Inspection Blocked or Failed — Never Assume Safe',
        hi: 'जाँच अवरुद्ध या विफल — इसे सुरक्षित न मानें',
      },
      httpOnlyNote: {
        en: 'Only HTTP/HTTPS links with a valid domain or public IP can be inspected statically.',
        hi: 'केवल वैध HTTP या HTTPS लिंक की ही स्टैटिक जाँच की जा सकती है।',
      },
      timeoutOrOfflineError: {
        en: 'Static inspection failed or timed out before receiving a safe response. Never interpret a timeout or unreachable page as safe.',
        hi: 'सुरक्षित उत्तर मिलने से पहले स्टैटिक जाँच विफल हुई या समय-सीमा समाप्त हो गई। अधूरी जाँच को सुरक्षित न समझें।',
      },
      metaStatusLabel: { en: 'HTTP Status', hi: 'HTTP स्थिति' },
      metaTypeLabel: { en: 'Content Type', hi: 'सामग्री प्रकार' },
      metaSizeLabel: { en: 'Downloaded', hi: 'पढ़ा गया आकार' },
      metaTimeLabel: { en: 'Inspected At', hi: 'जाँच समय' },
      redirectHeading: { en: 'Redirect Chain', hi: 'रीडायरेक्ट श्रृंखला' },
      noRedirects: { en: 'Direct response (0 redirects)', hi: 'सीधा उत्तर (कोई रीडायरेक्ट नहीं)' },
      titleLabel: { en: 'Page Title', hi: 'पेज शीर्षक' },
      descriptionLabel: { en: 'Meta Description', hi: 'मेटा विवरण' },
      visibleTextLabel: { en: 'Extracted Visible Text (Escaped Plain Text)', hi: 'निकाला गया दृश्य टेक्स्ट (सादा टेक्स्ट)' },
      noVisibleText: { en: 'No visible plain text found after stripping active scripts and tags.', hi: 'स्क्रिप्ट हटाने के बाद कोई पठनीय सादा टेक्स्ट नहीं मिला।' },
      formsHeading: { en: 'Forms & Credential Field Warnings', hi: 'फ़ॉर्म और पासवर्ड/OTP चेतावनी' },
      noFormsText: { en: 'No HTML forms detected.', hi: 'कोई HTML फ़ॉर्म नहीं मिला।' },
      sensitiveFormBadge: { en: 'SENSITIVE / CREDENTIAL FIELDS', hi: 'संवेदनशील / पासवर्ड फ़ील्ड' },
      passiveTagsNote: { en: 'Blocked non-executed elements', hi: 'रोके गए तत्व (चलाए नहीं गए)' },
      metaRefreshWarn: { en: 'Meta-refresh redirect tag detected (ignored; never followed).', hi: 'Meta-refresh रीडायरेक्ट टैग मिला (अनदेखा किया गया; फ़ॉलो नहीं हुआ)।' },
      advisoryHeading: { en: 'Advisory Static Content Signals', hi: 'सहायक स्टैटिक सामग्री संकेत' },
      analyzeConsentBtn: {
        en: 'Analyze Extracted Text in Full Report',
        hi: 'निकाले गए टेक्स्ट की पूरी रिपोर्ट जाँच करें',
      },
    },
  },
  breakdown: {
    title: {
      en: 'Risk Breakdown: Authoritative Rules & Advisory ML',
      hi: 'जोखिम विश्लेषण: निर्णायक नियम बनाम सहायक ML',
    },
    authorityNote: {
      en: 'The Deterministic Rule Engine decides the authoritative verdict and heuristic risk score. ML classifiers provide independent statistical similarity signals from public datasets—never calibrated scam probabilities.',
      hi: 'अंतिम निर्णय और अनुमानित स्कोर पूरी तरह नियम-आधारित इंजन तय करता है। ML क्लासिफ़ायर केवल सार्वजनिक डेटासेट पर आधारित स्वतंत्र सांख्यिकीय संकेत देते हैं—ये कोई निश्चित प्रतिशत नहीं हैं।',
    },
    fallbackReportNotice: {
      en: 'Local Fallback Result: FastAPI backend was unreachable during this scan, so only browser rules ran and ML classifiers remained inactive.',
      hi: 'स्थानीय फ़ॉलबैक परिणाम: जाँच के समय FastAPI बैकएंड उपलब्ध नहीं था, इसलिए केवल ब्राउज़र के नियम चले और ML मॉडल निष्क्रिय रहे।',
    },
    rulesTitle: { en: 'Deterministic Rule Engine', hi: 'नियम-आधारित जाँच इंजन' },
    rulesScoreLabel: { en: 'Heuristic Risk Score', hi: 'अनुमानित नियम स्कोर' },
    rulesActiveBackend: { en: 'Authoritative · FastAPI', hi: 'निर्णायक · FastAPI' },
    rulesActiveFallback: {
      en: 'Authoritative · Local Fallback',
      hi: 'निर्णायक · स्थानीय फ़ॉलबैक',
    },
    urlMlTitle: { en: 'URL ML Classifier', hi: 'URL ML क्लासिफ़ायर' },
    msgMlTitle: { en: 'Message ML Classifier', hi: 'संदेश ML क्लासिफ़ायर' },
    modelStatusLabel: { en: 'Model Status', hi: 'मॉडल स्थिति' },
    predictionLabel: { en: 'ML Signal', hi: 'ML संकेत' },
    rawScoreLabel: { en: 'Uncalibrated Dataset Score', hi: 'डेटासेट बेंचमार्क स्कोर' },
    rawScoreCaveat: {
      en: 'raw 0–1 model logit output (not a % scam probability)',
      hi: '0–1 सांख्यिकीय स्कोर (यह स्कैम की % संभावना नहीं है)',
    },
    indicatorsLabel: {
      en: 'Top Contributing Indicators',
      hi: 'प्रमुख योगदान देने वाले संकेत',
    },
    evidenceSynthesisTitle: {
      en: 'Signal Agreement & Disagreement Check',
      hi: 'नियम और ML संकेत तुलना',
    },
    disagreementItemsLabel: {
      en: 'Signals that disagree:',
      hi: 'असहमत संकेत:',
    },
    ruleSignalChip: { en: 'Rules', hi: 'नियम' },
    mlSignalChip: { en: 'ML Signal', hi: 'ML संकेत' },
    confidenceLabel: { en: 'ML Confidence', hi: 'ML विश्वास' },
    confidenceLevels: {
      high: { en: 'High Margin', hi: 'उच्च अंतर' },
      medium: { en: 'Moderate Margin', hi: 'मध्यम अंतर' },
      low: { en: 'Low / Borderline', hi: 'कम / सीमांत' },
      unavailable: { en: 'Unavailable', hi: 'अनुपलब्ध' },
    },
    noPositiveIndicators: {
      en: 'No individual features strongly pushed this score toward scam.',
      hi: 'इस इनपुट में स्कैम की ओर बढ़ाने वाले कोई प्रमुख फ़ीचर नहीं मिले।',
    },
    latencyLabel: { en: 'ML Inference Latency', hi: 'ML जाँच समय' },
    mlStatuses: {
      active: { en: 'ACTIVE', hi: 'सक्रिय' },
      not_applicable: { en: 'SKIPPED', hi: 'लागू नहीं' },
      unsupported_script: {
        en: 'UNSUPPORTED SCRIPT (DEVANAGARI)',
        hi: 'असमर्थित लिपि (देवनागरी)',
      },
      unavailable: { en: 'UNAVAILABLE', hi: 'अनुपलब्ध' },
    },
    unsupportedDevanagariFallback: {
      en: 'Predominantly Devanagari Hindi text is omitted from ML scoring because no verified labelled Devanagari corpus was available for training. Deterministic Hindi rules remain active.',
      hi: 'देवनागरी हिंदी संदेशों के लिए सत्यापित डेटासेट उपलब्ध न होने के कारण ML स्कोर नहीं दिखाया गया है। हिंदी नियम इंजन पूरी तरह सक्रिय है।',
    },
    unavailableFallbackNote: {
      en: 'ML classifier unavailable (backend offline or artifact could not be verified). Deterministic rules remain authoritative.',
      hi: 'ML मॉडल उपलब्ध नहीं है (बैकएंड ऑफ़लाइन या फ़ाइल सत्यापित नहीं)। नियम-आधारित जाँच निर्णायक बनी रहती है।',
    },
    noRulesHit: {
      en: 'No phishing URL or scam language rules were triggered.',
      hi: 'फ़िशिंग या स्कैम भाषा से जुड़ा कोई भी नियम सक्रिय नहीं हुआ।',
    },
    noRulesHitFallback: {
      en: 'No known browser rules matched, yet live ML & backend checks did not run. Never treat an unverified offline fallback as SAFE.',
      hi: 'ब्राउज़र के ज्ञात नियम सक्रिय नहीं हुए, लेकिन लाइव ML और बैकएंड जाँच नहीं चल सकी। असत्यापित ऑफ़लाइन परिणाम को कभी सुरक्षित (SAFE) न मानें।',
    },
  },
  nextSteps: {
    title: { en: 'What To Do Next', hi: 'आगे क्या करें (सुरक्षा कदम)' },
    subtitle: {
      en: 'Follow these verified safety steps if you received this message.',
      hi: 'यदि आपको ऐसा संदेश मिला है, तो इन आधिकारिक सुरक्षा निर्देशों का पालन करें।',
    },
    steps: [
      {
        title: { en: 'Do not open suspicious links', hi: 'संदिग्ध लिंक बिल्कुल न खोलें' },
        desc: {
          en: 'Never tap shortened URLs, look-alike bank portals, or .apk file downloads sent via SMS or WhatsApp.',
          hi: 'SMS या व्हाट्सऐप पर आए छोटे लिंक, नकली बैंक वेबसाइट या .apk फ़ाइल डाउनलोड लिंक पर क्लिक न करें।',
        },
      },
      {
        title: {
          en: 'Never share OTP, PIN, or banking credentials',
          hi: 'OTP, UPI PIN या बैंक जानकारी कभी साझा न करें',
        },
        desc: {
          en: 'No bank, RBI, TRAI, or courier official ever asks for your OTP, CVV, or UPI PIN to stop an account block or send a refund.',
          hi: 'कोई भी बैंक, RBI, TRAI या कूरियर कंपनी खाता बचाने या रिफंड देने के लिए कभी OTP, CVV या UPI PIN नहीं मांगती।',
        },
      },
      {
        title: {
          en: 'Lost money? Call 1930 & report on cybercrime.gov.in',
          hi: 'पैसे कट गए हैं? तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर रिपोर्ट करें',
        },
        desc: {
          en: 'Call the 24×7 National Cybercrime Helpline 1930 immediately within the golden hour to freeze fraudulent transfers, and file a formal report online.',
          hi: 'धोखाधड़ी की राशि को फ्रीज़ करवाने के लिए बिना देरी 24×7 हेल्पलाइन 1930 पर कॉल करें और आधिकारिक पोर्टल पर शिकायत दर्ज करें।',
        },
      },
    ],
    chakshuTitle: {
      en: 'Report Fraud Calls/SMS Before Loss: Chakshu (Sanchar Saathi)',
      hi: 'नुकसान से पहले संदिग्ध कॉल/मैसेज रिपोर्ट करें: चक्षु (संचार साथी)',
    },
    chakshuDesc: {
      en: 'Received a fake KYC, TRAI, or courier SMS without losing money yet? Report the sender on the Department of Telecommunications Chakshu portal.',
      hi: 'यदि पैसे नहीं कटे हैं लेकिन आपको फर्जी KYC, TRAI या कूरियर संदेश मिला है, तो दूरसंचार विभाग के चक्षु पोर्टल पर शिकायत करें।',
    },
    chakshuBtn: { en: 'Open Sanchar Saathi', hi: 'संचार साथी खोलें' },
    cyberBtn: { en: 'Open cybercrime.gov.in', hi: 'cybercrime.gov.in खोलें' },
  },
  history: {
    title: { en: 'Scan History & Category Summary', hi: 'जाँच इतिहास और श्रेणी विवरण' },
    sqliteNotice: {
      en: 'Development SQLite log active on this local server. Public production mode disables shared server history to protect visitor privacy.',
      hi: 'इस लोकल सर्वर पर डेवलपमेंट SQLite इतिहास सक्रिय है। सार्वजनिक प्रोडक्शन मोड में गोपनीयता के लिए साझा सर्वर इतिहास बंद रहता है।',
    },
    localOnlyPrivacyNotice: {
      en: 'Public Privacy Mode: Shared server history is disabled on the backend so one visitor can never access another visitor’s scans. Your personal scans stay only in this browser.',
      hi: 'सार्वजनिक गोपनीयता मोड: बैकएंड पर साझा सर्वर इतिहास बंद है ताकि कोई भी विज़िटर किसी अन्य की जाँच न देख सके। आपकी व्यक्तिगत जाँच केवल इसी ब्राउज़र में सहेजी जाती है।',
    },
    fallbackNotice: {
      en: 'Backend unavailable — showing local browser fallback history. Pre-loaded entries are marked as Demo Records.',
      hi: 'बैकएंड अनुपलब्ध — स्थानीय ब्राउज़र फ़ॉलबैक इतिहास दिखाया जा रहा है। पहले से मौजूद प्रविष्टियाँ डेमो रिकॉर्ड के रूप में चिह्नित हैं।',
    },
    filterAll: { en: 'All', hi: 'सभी' },
    clearCustom: { en: 'Clear Browser History', hi: 'ब्राउज़र इतिहास साफ़ करें' },
    clearServerDev: { en: 'Clear Dev Server Log', hi: 'डेव सर्वर लॉग साफ़ करें' },
    resetDemo: { en: 'Reset Demo Data', hi: 'डेमो डेटा रीसेट करें' },
    refreshBtn: { en: 'Refresh', hi: 'रिफ्रेश करें' },
    chartTitle: { en: 'Scam Category Breakdown', hi: 'स्कैम श्रेणियों का विवरण' },
    chartEmpty: {
      en: 'Category trends will appear once scans are recorded.',
      hi: 'स्कैन सहेजे जाने के बाद यहाँ श्रेणियों का विवरण दिखेगा।',
    },
    tableTitle: { en: 'Recent Investigations', hi: 'हाल की जाँच सूची' },
    loadBtn: { en: 'Inspect Again', hi: 'दोबारा देखें' },
    demoBadge: { en: 'DEMO RECORD', hi: 'डेमो रिकॉर्ड' },
    localBadge: { en: 'LOCAL FALLBACK', hi: 'स्थानीय फ़ॉलबैक' },
    localBrowserBadge: { en: 'BROWSER LOCAL (ML)', hi: 'स्थानीय ब्राउज़र (ML)' },
    backendBadge: { en: 'SQLITE RECORD', hi: 'SQLITE रिकॉर्ड' },
    emptyHistoryTitle: {
      en: 'No saved scans in history yet',
      hi: 'अभी इतिहास में कोई सहेजी गई जाँच नहीं है',
    },
    emptyHistoryBody: {
      en: 'Analyze a message or link to store a temporary report in this session’s SQLite history log (history clears automatically on free-server restarts).',
      hi: 'इस सत्र के अस्थायी SQLite इतिहास में जाँच रिपोर्ट देखने के लिए कोई संदेश या लिंक जाँचें (फ़्री सर्वर रीस्टार्ट पर इतिहास अपने-आप साफ़ हो सकता है)।',
    },
    emptyHistoryBtn: { en: 'Go to Analyze', hi: 'संदेश जाँचें' },
    emptyFiltered: {
      en: 'No scan records match this filter.',
      hi: 'इस फ़िल्टर से मेल खाने वाला कोई रिकॉर्ड नहीं मिला।',
    },
    loadingText: {
      en: 'Loading scan history from backend...',
      hi: 'बैकएंड से जाँच इतिहास लोड हो रहा है...',
    },
  },
  awareness: {
    title: { en: 'Learn & Safety: Common Indian Digital Scams', hi: 'जागरूकता और सुरक्षा: प्रमुख भारतीय डिजिटल स्कैम' },
    subtitle: {
      en: 'Understand the warning signs, prevention tips, and official Indian reporting portals for the six most common scam patterns.',
      hi: 'इन छह आम ऑनलाइन धोखाधड़ी के तरीकों, चेतावनी संकेतों, बचाव के उपायों और आधिकारिक रिपोर्टिंग पोर्टलों को समझें।',
    },
    signsLabel: { en: 'Warning Signs', hi: 'चेतावनी के संकेत' },
    safeLabel: { en: 'How to Stay Safe', hi: 'बचाव का तरीका' },
    trySampleBtn: { en: 'Load Example in SCAM KAVACH', hi: 'SCAM KAVACH में उदाहरण जाँचें' },
    officialResourcesTitle: {
      en: 'Official Indian Cyber Fraud Reporting Channels',
      hi: 'आधिकारिक भारतीय साइबर धोखाधड़ी रिपोर्टिंग माध्यम',
    },
    officialResourcesSubtitle: {
      en: 'Always rely on verified government helplines and portals for reporting scams.',
      hi: 'किसी भी साइबर ठगी की रिपोर्टिंग के लिए केवल इन सत्यापित सरकारी माध्यमों का उपयोग करें।',
    },
  },
  quiz: {
    title: {
      en: 'Spot the Scam Mini-Quiz',
      hi: 'स्कैम पहचानें: संक्षिप्त प्रश्नोत्तरी',
    },
    subtitle: {
      en: 'Practice spotting common Indian delivery, APK, and electricity scams using safe synthetic scenarios.',
      hi: 'सुरक्षित सिंथेटिक उदाहरणों के साथ पार्सल, APK और बिजली ठगी के संकेतों को पहचानने का अभ्यास करें।',
    },
    progressLabel: { en: 'Scenario', hi: 'परिदृश्य' },
    ofLabel: { en: 'of', hi: 'में से' },
    scoreLabel: { en: 'Score', hi: 'अंक' },
    checkAnswerBtn: { en: 'Check Answer', hi: 'उत्तर जांचें' },
    nextQuestionBtn: { en: 'Next Scenario', hi: 'अगला परिदृश्य' },
    finishQuizBtn: { en: 'See Final Guidance', hi: 'अंतिम परिणाम देखें' },
    retakeBtn: { en: 'Retake Quiz', hi: 'फिर से खेलें' },
    otherOptionsHeading: {
      en: 'Why the other choices are unsafe:',
      hi: 'अन्य विकल्प असुरक्षित क्यों हैं:',
    },
    takeawayHeading: { en: 'Key Safety Rule', hi: 'प्रमुख सुरक्षा नियम' },
    finalTitle: { en: 'Quiz Complete — Safety Recap', hi: 'प्रश्नोत्तरी पूर्ण — सुरक्षा सारांश' },
    tipsHeading: {
      en: 'Three Everyday Habits to Stay Safe',
      hi: 'सुरक्षित रहने की तीन सरल आदतें',
    },
  },
  familyAlert: {
    sectionTitle: {
      en: 'Family Alert: One-Tap Share',
      hi: 'परिवार सुरक्षा चेतावनी: एक क्लिक में साझा करें',
    },
    sectionSubtitle: {
      en: 'Warn parents or family members with a clear, jargon-free alert. Raw message text, phone numbers, and suspicious links are removed automatically.',
      hi: 'माता-पिता या परिवार के सदस्यों को सरल भाषा में सावधान करें। आपका मूल संदेश, फ़ोन नंबर और संदिग्ध लिंक स्वचालित रूप से हटा दिए जाते हैं।',
    },
    jumpBtn: { en: 'Family Alert', hi: 'परिवार चेतावनी' },
    cardHeading: { en: 'Shareable Warning Card Preview', hi: 'चेतावनी कार्ड का पूर्वावलोकन' },
    reviewLabel: {
      en: 'Review or customize message before sharing',
      hi: 'साझा करने से पहले संदेश की समीक्षा करें',
    },
    resetTextBtn: { en: 'Reset Default Text', hi: 'मूल पाठ वापस लाएँ' },
    copyBtn: { en: 'Copy Warning', hi: 'चेतावनी कॉपी करें' },
    copiedBtn: { en: 'Copied!', hi: 'कॉपी हो गया!' },
    whatsappBtn: { en: 'Share on WhatsApp', hi: 'व्हाट्सऐप पर भेजें' },
    downloadPngBtn: { en: 'Download Card (.png)', hi: 'कार्ड डाउनलोड (.png)' },
    nativeShareBtn: { en: 'Share Card Image', hi: 'इमेज कार्ड साझा करें' },
    piiRemovedWarning: {
      en: 'Personal numbers, UPI handles, or direct URLs were detected in your custom edits—only share safe guidance.',
      hi: 'आपके संपादित संदेश में कोई नंबर या लिंक दिखाई दिया—केवल सुरक्षित चेतावनी साझा करने की सलाह दी जाती है।',
    },
    manualReviewNote: {
      en: 'SCAM KAVACH never sends messages automatically. Pressing WhatsApp only pre-fills your draft so you choose who receives it.',
      hi: 'SCAM KAVACH कभी अपने-आप कोई संदेश नहीं भेजता। व्हाट्सऐप बटन केवल ड्राफ्ट खोलता है; भेजने का निर्णय आपका है।',
    },
  },
  featurePhone: {
    eyebrow: { en: 'INCLUSIVE KEYPAD PHONE PROTOTYPE', hi: 'सुलभ कीपैड फ़ोन सुरक्षा प्रोटोटाइप' },
    sectionTitle: {
      en: 'Feature Phone Protection',
      hi: 'फीचर फ़ोन सुरक्षा',
    },
    sectionSubtitle: {
      en: 'Demonstrating how keypad phone users without smartphones can verify suspicious SMS messages and hear scam guidance through SMS replies and IVR menus powered by SCAM KAVACH.',
      hi: 'यह दर्शाता है कि बिना स्मार्टफोन वाले बेसिक कीपैड फ़ोन उपयोगकर्ता भी SMS चेतावनी उत्तर और IVR वॉइस मेनू के जरिए SCAM KAVACH जाँच इंजन का लाभ कैसे ले सकते हैं।',
    },
    prototypeBanner: {
      en: 'Hackathon Prototype Simulator: No real SMS messages are dispatched and no live telecom calls or voice streams are placed here. All detections run live through the SCAM KAVACH backend.',
      hi: 'हैकाथॉन प्रोटोटाइप सिम्युलेटर: यहाँ से कोई वास्तविक SMS नहीं भेजा जाता और न ही कोई असली फ़ोन कॉल लगती है। सभी जाँच सीधे SCAM KAVACH के नियम व ML इंजन से होती हैं।',
    },
    smsSectionTitle: {
      en: 'A. SMS Scam Checker (Keypad Simulation)',
      hi: 'A. SMS स्कैम जाँच (कीपैड सिम्युलेटर)',
    },
    smsInputLabel: {
      en: 'Received SMS Text on Keypad Phone',
      hi: 'कीपैड फ़ोन पर प्राप्त SMS लिखें या पेस्ट करें',
    },
    smsPlaceholder: {
      en: 'Type or paste an SMS here (max 600 chars), or pick a sample below...',
      hi: 'यहाँ प्राप्त SMS लिखें (अधिकतम 600 अक्षर), या नीचे से एक उदाहरण चुनें...',
    },
    smsLangLabel: { en: 'SMS Reply Language', hi: 'SMS उत्तर भाषा' },
    analyzeSmsBtn: { en: 'Analyze SMS', hi: 'SMS जाँचें' },
    analyzingSmsBtn: { en: 'Checking via Backend...', hi: 'बैकएंड जाँच जारी...' },
    smsEmptyError: {
      en: 'Please enter at least 4 characters of SMS text to test.',
      hi: 'जाँच करने के लिए कम से कम 4 अक्षरों का SMS लिखें।',
    },
    smsBackendError: {
      en: 'Feature phone SMS check failed or backend is offline. Never treat unverified messages as safe.',
      hi: 'फ़ीचर फ़ोन SMS जाँच विफल रही या बैकएंड बंद है। अपरीक्षित संदेश को कभी सुरक्षित न मानें।',
    },
    lcdHeaderLabel: { en: 'SIMULATED KEYPAD INBOX · NO REAL SMS SENT', hi: 'सिम्युलेटेड कीपैड इनबॉक्स · वास्तविक SMS नहीं भेजा गया' },
    lcdPlaceholder: {
      en: 'Submit an SMS to preview the compact <=160-character reply on a basic keypad screen.',
      hi: 'बेसिक कीपैड स्क्रीन पर छोटा SMS चेतावनी उत्तर देखने के लिए संदेश जाँचें।',
    },
    smsCharsUnit: { en: 'chars', hi: 'अक्षर' },
    reasonLabel: { en: 'Reason Detected', hi: 'पहचाना गया कारण' },
    actionLabel: { en: 'Recommended Safety Action', hi: 'सुझाया गया सुरक्षित कदम' },
    maskedPhoneLabel: { en: 'Masked Phone Numbers Found', hi: 'मास्क किए गए फ़ोन नंबर' },
    ivrSectionTitle: {
      en: 'B. IVR Awareness Call Simulator (No Live Call)',
      hi: 'B. IVR जागरूकता कॉल सिम्युलेटर (वास्तविक कॉल नहीं)',
    },
    ivrBadge: {
      en: 'SIMULATED IVR SCRIPT · NO AUDIO CALL',
      hi: 'सिम्युलेटेड IVR स्क्रिप्ट · वास्तविक कॉल नहीं',
    },
    ivrHint: {
      en: 'Press digits 1–5 on the keypad below or click an option to view the spoken bilingual awareness script.',
      hi: 'नीचे दिए कीपैड पर 1 से 5 दबाएँ या कोई विकल्प चुनकर हिंदी/अंग्रेज़ी जागरूकता स्क्रिप्ट देखें।',
    },
    ivrLoadingText: { en: 'Loading IVR menu & guidance...', hi: 'IVR मेनू और जानकारी लोड हो रही है...' },
    ivrScriptLabel: { en: 'Simulated IVR Spoken Guidance', hi: 'सिम्युलेटेड IVR वॉइस स्क्रिप्ट' },
    ivrTakeawayLabel: { en: 'Key Safety Rule', hi: 'मुख्य सुरक्षा नियम' },
    familyTitle: {
      en: 'C. Family Assistance Integration (Opt-In Only)',
      hi: 'C. परिवार सहायता (केवल आपकी अनुमति से)',
    },
    familyDesc: {
      en: 'After a keypad-phone SMS is flagged, a relative can generate a clean, PII-scrubbed Family Alert using SCAM KAVACH’s existing alert builder. Nothing is ever auto-sent.',
      hi: 'SMS में जोखिम मिलने पर परिवार का कोई सदस्य बिना फ़ोन नंबर या लिंक साझा किए SCAM KAVACH चेतावनी कार्ड तैयार कर सकता है। कुछ भी अपने-आप नहीं भेजा जाता।',
    },
    familyEmptyHint: {
      en: 'Analyze an SMS above to preview a scrubbed Family Alert card powered by the shared Family Alert builder.',
      hi: 'साझा करने योग्य परिवार चेतावनी कार्ड देखने के लिए पहले ऊपर कोई SMS जाँचें।',
    },
    archTitle: {
      en: 'Feature Phone Support — Proposed Communication Architecture',
      hi: 'फीचर फ़ोन सहायता — प्रस्तावित संचार प्रणाली',
    },
    archFlowSteps: [
      { en: 'Keypad Phone', hi: 'कीपैड फ़ोन' },
      { en: 'SMS Gateway / IVR Provider', hi: 'SMS गेटवे / IVR सेवा' },
      { en: 'SCAM KAVACH FastAPI Backend', hi: 'SCAM KAVACH FastAPI बैकएंड' },
      { en: 'Existing Rule + ML Detection Engine', hi: 'नियम + ML जाँच इंजन' },
      { en: 'SMS Warning / Voice Guidance / Family Alert', hi: 'SMS चेतावनी / वॉइस मार्गदर्शन / परिवार अलर्ट' },
    ],
    archWorkingTitle: { en: 'Working Prototype (Implemented Now)', hi: 'कार्यशील प्रोटोटाइप (अभी उपलब्ध)' },
    archWorkingPoints: [
      {
        en: 'POST /api/v1/feature-phone/analyze-sms reuses the exact FastAPI Rule + ML pipeline and formats concise <=160-char EN/HI warnings without saving raw messages.',
        hi: 'POST /api/v1/feature-phone/analyze-sms बिना संदेश सहेजे मौजूदा नियम व ML इंजन से <=160 अक्षरों का छोटा चेतावनी उत्तर बनाता है।',
      },
      {
        en: 'GET /api/v1/feature-phone/ivr/menu and /option/{1..5} serve verified English & Hindi IVR awareness scripts.',
        hi: 'GET /api/v1/feature-phone/ivr/menu और /option/{1..5} अंग्रेज़ी और हिंदी IVR जागरूकता स्क्रिप्ट प्रदान करते हैं।',
      },
      {
        en: 'Reuses the PII-scrubbed Family Alert workflow with zero automatic transmission.',
        hi: 'बिना ऑटो-भेजे मौजूदा सुरक्षित परिवार चेतावनी कार्ड का पुनः उपयोग करता है।',
      },
    ],
    archFutureTitle: { en: 'Future Telecom Integration (Planned)', hi: 'भविष्य का टेलीकॉम एकीकरण (प्रस्तावित)' },
    archFuturePoints: [
      {
        en: 'TRAI DLT-registered SMS aggregator & toll-free shortcode to accept forwarded SMS directly from keypad phones.',
        hi: 'कीपैड फ़ोन से सीधे SMS प्राप्त करने हेतु TRAI DLT पंजीकृत SMS गेटवे और टोल-फ़्री नंबर।',
      },
      {
        en: 'PSTN / SIP cloud telephony IVR provider with Hindi/English text-to-speech playback and DTMF keypad routing.',
        hi: 'हिंदी व क्षेत्रीय भाषाओं में ऑडियो कॉल चलाने के लिए क्लाउड टेलीफोनी और DTMF IVR प्रदाता।',
      },
    ],
  },
  pwa: {
    installBadge: {
      en: 'INSTALLABLE APP (PWA)',
      hi: 'इंस्टॉल करने योग्य ऐप (PWA)',
    },
    installedBadge: {
      en: 'APP INSTALLED',
      hi: 'ऐप इंस्टॉल है',
    },
    sectionTitle: {
      en: 'Install SCAM KAVACH on Android or Desktop',
      hi: 'एंड्रॉयड या डेस्कटॉप पर SCAM KAVACH इंस्टॉल करें',
    },
    sectionDesc: {
      en: 'Install SCAM KAVACH as a standalone app from your browser. Only the static app shell is cached; messages, URLs, screenshots, and scan verdicts are never stored offline in the service worker.',
      hi: 'ब्राउज़र से SCAM KAVACH को एक अलग ऐप की तरह इंस्टॉल करें। केवल ऐप शेल ही सेव होता है; आपके संदेश, लिंक, स्क्रीनशॉट या स्कैन परिणाम कभी ऑफ़लाइन कैश नहीं होते।',
    },
    installBtn: {
      en: 'Install SCAM KAVACH App',
      hi: 'SCAM KAVACH ऐप इंस्टॉल करें',
    },
    installedNote: {
      en: 'Running or installed as a standalone app. Use the scanner above any time you receive a suspicious message.',
      hi: 'यह ऐप स्टैंडअलोन मोड में तैयार है। जब भी कोई संदिग्ध संदेश आए, सीधे ऊपर दिए स्कैनर से जाँच करें।',
    },
    installDeclinedNote: {
      en: 'Install prompt dismissed. You can still install SCAM KAVACH anytime from Chrome menu -> Install app.',
      hi: 'इंस्टॉल अनुरोध बंद किया गया। आप बाद में भी Chrome मेनू -> Install app से इसे जोड़ सकते हैं।',
    },
    androidGuideTitle: {
      en: 'How to install on Android Chrome:',
      hi: 'एंड्रॉयड Chrome पर इंस्टॉल करने का तरीका:',
    },
    androidSteps: [
      {
        en: 'Open SCAM KAVACH in Android Chrome over HTTPS (or localhost for demo).',
        hi: 'एंड्रॉयड Chrome में SCAM KAVACH को HTTPS (या डेमो के लिए localhost) पर खोलें।',
      },
      {
        en: 'Tap the top-right browser menu (⋮) and choose "Install app" or "Add to Home screen".',
        hi: 'ऊपर दाईं ओर ब्राउज़र मेनू (⋮) दबाएँ और "Install app" या "Add to Home screen" चुनें।',
      },
      {
        en: 'Launch SCAM KAVACH from your Home Screen icon as a fast standalone checker.',
        hi: 'होम स्क्रीन आइकन से SCAM KAVACH को एक अलग ऐप की तरह खोलें।',
      },
    ],
    offlineBannerTitle: {
      en: 'You are currently offline — live backend checks are unavailable.',
      hi: 'आप अभी ऑफ़लाइन हैं — लाइव बैकएंड जाँच उपलब्ध नहीं है।',
    },
    offlineBannerBody: {
      en: 'Only the SCAM KAVACH interface shell is available offline. Never treat an offline screen or old result as a fresh SAFE verdict; reconnect before trusting unknown links, screenshots, or KYC messages.',
      hi: 'ऑफ़लाइन स्थिति में केवल ऐप इंटरफ़ेस खुलता है। किसी भी पुरानी स्क्रीन को नया सुरक्षित (SAFE) निर्णय न मानें; किसी संदिग्ध लिंक, स्क्रीनशॉट या KYC संदेश पर भरोसा करने से पहले इंटरनेट से जुड़कर दोबारा जाँच करें।',
    },
    sharedBackendBadge: {
      en: 'SHARED FASTAPI ENGINE · PWA + EXTENSION',
      hi: 'एकल FastAPI इंजन · PWA + एक्सटेंशन',
    },
    extensionGuideTitle: {
      en: 'Chrome Extension (Developer Unpacked):',
      hi: 'Chrome एक्सटेंशन (डेवलपर मोड इंस्टॉल):',
    },
    extensionSteps: [
      {
        en: 'Open chrome://extensions in Chrome and enable Developer mode.',
        hi: 'Chrome में chrome://extensions खोलें और Developer mode चालू करें।',
      },
      {
        en: 'Click "Load unpacked" and select the browser-extension/ directory.',
        hi: '"Load unpacked" पर क्लिक करें और browser-extension/ फ़ोल्डर चुनें।',
      },
      {
        en: 'Open any website tab and click SCAM KAVACH -> "Check Current Website" (uses the exact same FastAPI backend).',
        hi: 'किसी भी वेबसाइट टैब पर SCAM KAVACH -> "वर्तमान वेबसाइट जाँचें" दबाएँ (वही FastAPI बैकएंड)।',
      },
    ],
    demoJourneyTitle: {
      en: 'Evaluator Demo Journey & Transparency:',
      hi: 'मूल्यांकनकर्ता डेमो मार्गदर्शिका व पारदर्शिता:',
    },
    demoJourneyNote: {
      en: 'Select a synthetic scam chip -> inspect Red-Pen highlights & URL Anatomy -> test opt-in Domain Intel or Safe Sandbox -> try Screenshot/QR OCR & Feature Phone mode -> verify current tab via Chrome Extension. Note: Feature Phone SMS/IVR simulates telecom gateway workflows and does not transmit real carrier SMS or phone calls yet.',
      hi: 'ऊपर से एक नकली स्कैम उदाहरण चुनें -> लाल-कलम निशान व URL संरचना देखें -> वैकल्पिक डोमेन इंटेल व सेफ़ सैंडबॉक्स जाँचें -> स्क्रीनशॉट/QR OCR और कीपैड फ़ीचर फ़ोन मोड देखें -> Chrome एक्सटेंशन से टैब लिंक परखें। नोट: फ़ीचर फ़ोन SMS/IVR केवल प्रोटोटाइप सिमुलेशन है; अभी वास्तविक टेलीकॉम SMS या कॉल नहीं भेजी जाती।',
    },
  },
  footer: {
    disclaimer: {
      en: 'SCAM KAVACH (SW-16) — Explainable Indian scam & phishing inspector. Deterministic rules lead every verdict alongside FastAPI ML classifiers under a strict zero-fetch policy.',
      hi: 'SCAM KAVACH (SW-16) — व्याख्यात्मक भारतीय स्कैम व फ़िशिंग जाँच प्रणाली। सख्त जीरो-फ़ेच सुरक्षा नीति के तहत नियम-आधारित निर्णय और FastAPI ML वर्गीकरण।',
    },
  },
  blockchain: {
    eyebrow: { en: 'PRIVACY V2 KEYED COMMITMENT · POLYGON AMOY TESTNET', hi: 'प्राइवेसी v2 कीड कमिटमेंट · Polygon Amoy टेस्टनेट' },
    title: {
      en: 'Blockchain Evidence Integrity Verification',
      hi: 'ब्लॉकचेन साक्ष्य अखंडता सत्यापन',
    },
    subtitle: {
      en: 'Anchor or verify ONLY a 32-byte keyed HMAC-SHA256 commitment digest of your reviewed evidence snapshot on Polygon Amoy Testnet. Unsalted URL hashes, draft hashes, timestamps, rules, and raw PII never enter on-chain calldata.',
      hi: 'समीक्षित साक्ष्य स्नैपशॉट का केवल 32-बाइट कीड HMAC-SHA256 कमिटमेंट हैश Polygon Amoy टेस्टनेट पर एंकर या सत्यापित करें। बिना सॉल्ट वाले URL हैश, ड्राफ्ट हैश, टाइमस्टैम्प, नियम या मूल व्यक्तिगत डेटा ऑन-चेन नहीं जाता।',
    },
    whatGoesOnChainTitle: {
      en: 'What stays private vs. what becomes public on Polygon Amoy:',
      hi: 'क्या निजी रहता है बनाम Polygon Amoy पर क्या सार्वजनिक होता है:',
    },
    privacyWarningTitle: {
      en: 'Privacy & Consent Notice (Mandatory Before Anchoring)',
      hi: 'गोपनीयता एवं सहमति सूचना (एंकर करने से पहले अनिवार्य)',
    },
    consentCheckbox: {
      en: 'I understand only the irreversible 32-byte keyed commitment digest enters Polygon Amoy Testnet, my wallet address and block timestamp are public on-chain, blockchain verification proves timestamp integrity (not allegation truth), and I explicitly approve wallet/signer confirmation.',
      hi: 'मैं समझता/समझती हूँ कि केवल अपरिवर्तनीय 32-बाइट कीड कमिटमेंट हैश ही Polygon Amoy टेस्टनेट पर जाएगा, मेरा वॉलेट पता और ब्लॉक समय ऑन-चेन सार्वजनिक होगा, यह केवल समयबद्ध अखंडता प्रमाणित करता है (आरोप की सत्यता नहीं), और मैं स्पष्ट रूप से इसकी पुष्टि करता/करती हूँ।',
    },
    anchorBtn: { en: 'Anchor v2 Digest (Amoy)', hi: 'v2 हैश एंकर करें (Amoy)' },
    verifyBtn: { en: 'Verify Evidence Integrity', hi: 'साक्ष्य अखंडता सत्यापित करें' },
    copyTxBtn: { en: 'Copy Tx Hash', hi: 'Tx हैश कॉपी करें' },
    copyDigestBtn: { en: 'Copy Anchor Digest', hi: 'एंकर हैश कॉपी करें' },
    explorerLinkLabel: { en: 'View Transaction on Amoy Polygonscan', hi: 'Amoy Polygonscan पर लेनदेन देखें' },
    downloadBundleBtn: {
      en: 'Download Private v2 Proof Bundle (.json)',
      hi: 'निजी v2 प्रूफ बंडल डाउनलोड करें (.json)',
    },
    verifyUploadedBundleBtn: {
      en: 'Verify v2 Bundle Offline + On-Chain',
      hi: 'v2 बंडल ऑफलाइन + ऑन-चेन जांचें',
    },
    bundleConfidentialWarning: {
      en: 'CONFIDENTIAL PROOF BUNDLE: Anyone possessing this file holds your private commitmentKey and bundleNonce and can inspect all included fields and verify or test candidate claims against its commitments. Default export omits raw messages, URLs, phones, UPIs, passwords, OTPs, OCR text, QR payloads, and complaint drafts. Do not upload publicly or share alongside your wallet transaction hash.',
      hi: 'गोपनीय प्रूफ बंडल: इस फ़ाइल को रखने वाला कोई भी व्यक्ति आपकी गुप्त commitmentKey व bundleNonce से इसमें मौजूद फ़ील्ड देख सकता है और संभावित साक्ष्यों को इसके कमिटमेंट से सत्यापित कर सकता है। डिफ़ॉल्ट निर्यात में मूल संदेश, URL, फ़ोन, UPI, पासवर्ड, OTP, OCR व शिकायत ड्राफ्ट नहीं होते। इसे सार्वजनिक न करें।',
    },
    v2ModeLabel: {
      en: 'Privacy v2 (Keyed HMAC-SHA256 + CSRNG Nonce)',
      hi: 'प्राइवेसी v2 (कीड HMAC-SHA256 + CSRNG नॉन्स)',
    },
    v1LegacyModeLabel: {
      en: 'Legacy v1 Compatibility (SHA-256)',
      hi: 'लिगेसी v1 संगतता (SHA-256)',
    },
    statusLabels: {
      VERIFIED: { en: 'VERIFIED', hi: 'सत्यापित (VERIFIED)' },
      MISMATCH: { en: 'MISMATCH', hi: 'मेल नहीं खाया (MISMATCH)' },
      NOT_ANCHORED: { en: 'NOT ANCHORED', hi: 'दर्ज नहीं (NOT ANCHORED)' },
      VERIFICATION_UNAVAILABLE: {
        en: 'VERIFICATION UNAVAILABLE',
        hi: 'सत्यापन अनुपलब्ध (UNAVAILABLE)',
      },
    },
  },
  reliability: {
    eyebrow: {
      en: 'TRANSPARENCY & EVALUATION REPORT',
      hi: 'पारदर्शिता एवं मूल्यांकन रिपोर्ट',
    },
    title: {
      en: 'How Reliable Is Scam Kavach?',
      hi: 'SCAM KAVACH कितना भरोसेमंद है?',
    },
    subtitle: {
      en: 'Honest separation of original ML model test scores, a 50-message synthetic Indian end-to-end benchmark, UNKNOWN/abstained checks, and real system limits.',
      hi: 'मूल ML मॉडल परीक्षण स्कोर, 50-संदेशों के सिंथेटिक भारतीय बेंचमार्क, अज्ञात (UNKNOWN) स्थितियों और सिस्टम की वास्तविक सीमाओं का ईमानदार विवरण।',
    },
    plainIntroTitle: {
      en: 'Plain-Language Summary for Reviewers & Judges',
      hi: 'समीक्षकों व उपयोगकर्ताओं के लिए सरल सारांश',
    },
    plainIntroBody: {
      en: 'SCAM KAVACH uses deterministic scam rules first, statistical ML classifiers second, and an explicit disagreement/abstain state (UNKNOWN) whenever signals conflict or text format falls outside ML training coverage. We never inflate scores by hiding UNKNOWN checks inside SAFE or counting them as correct.',
      hi: 'SCAM KAVACH पहले स्पष्ट स्कैम नियमों का उपयोग करता है, फिर सांख्यिकीय ML मॉडल से जाँचता है, और जब संकेत आपस में टकराते हैं या भाषा ML सीमा से बाहर होती है तब जानबूझकर UNKNOWN दिखाता है। हम UNKNOWN मामलों को कभी SAFE या सही मानकर आँकड़े बढ़ाकर नहीं दिखाते।',
    },
    practiceTitle: {
      en: 'What this means in practice',
      hi: 'व्यावहारिक उपयोग में इसका क्या अर्थ है',
    },
    practiceBullets: [
      {
        en: 'HIGH or MEDIUM severity means concrete scam indicators triggered: pause immediately, never click links, install APKs, or enter OTP/UPI PIN.',
        hi: 'HIGH या MEDIUM स्तर मिलने पर ठोस स्कैम संकेत पाए गए हैं: तुरंत रुकें, कोई लिंक न खोलें, APK इंस्टॉल न करें और OTP/UPI PIN न डालें।',
      },
      {
        en: 'UNKNOWN means signals conflicted or live ML could not confirm safety (for example, legitimate Indian transaction wording that differs from English training spam, or novel scam wording without exact rule keywords). Always verify independently via your bank’s official app or 1930.',
        hi: 'UNKNOWN का अर्थ है कि संकेत मिश्रित रहे या सिस्टम सुरक्षा की पुष्टि नहीं कर सका (जैसे भारतीय बैंकिंग संदेश बनाम अंग्रेज़ी ML डेटा, या नए तरह का स्कैम)। इसे सुरक्षित न मानें—आधिकारिक ऐप या 1930 से पुष्टि करें।',
      },
      {
        en: 'LOW (SAFE) only means zero known scam triggers fired during verified inspection—not a mathematical safety guarantee against newly invented scams.',
        hi: 'LOW (SAFE) का अर्थ केवल यह है कि ज्ञात स्कैम नियम नहीं मिले—यह नए या अज्ञात तरीकों से पूर्ण सुरक्षा की गारंटी नहीं है।',
      },
    ],
    modelSectionTitle: {
      en: '1. Existing ML Model Evaluation Metrics (Held-Out Training Test Splits)',
      hi: '1. मौजूदा ML मॉडल मूल्यांकन आँकड़े (मूल परीक्षण डेटा पर)',
    },
    modelSectionBadge: {
      en: 'ORIGINAL MODEL TEST DATA ONLY — NOT THE INDIAN BENCHMARK',
      hi: 'केवल मूल मॉडल डेटासेट — नए भारतीय बेंचमार्क के परिणाम नहीं',
    },
    modelSectionIntro: {
      en: 'These numbers measure the two frozen TF-IDF + Logistic Regression classifiers on their original academic dataset test splits before integration. They do not measure full end-to-end Indian scam prevalence.',
      hi: 'ये आँकड़े दोनों स्थिर (फ्रीज़्ड) TF-IDF + Logistic Regression मॉडलों के उनके मूल शैक्षणिक डेटासेट परीक्षण भाग पर प्रदर्शन को दर्शाते हैं—यह भारतीय बेंचमार्क का परिणाम नहीं है।',
    },
    benchmarkSectionTitle: {
      en: '2. Indian End-to-End Evaluation Benchmark (50 Synthetic Messages)',
      hi: '2. भारतीय एंड-टू-एंड मूल्यांकन बेंचमार्क (50 सिंथेटिक संदेश)',
    },
    benchmarkSectionIntro: {
      en: 'Every benchmark message ran offline through the real, unmodified Rule + ML + Evidence + Severity backend pipeline. Positive = SCAM/SUSPICIOUS (MEDIUM/HIGH); Negative = SAFE (LOW); UNKNOWN/UNAVAILABLE abstentions are counted separately and excluded from binary TP/TN/FP/FN.',
      hi: 'बेंचमार्क का हर संदेश बिना किसी बदलाव के वास्तविक बैकएंड नियम + ML + गंभीरता पाइपलाइन से चलाया गया। पॉज़िटिव = SCAM/SUSPICIOUS (MEDIUM/HIGH); नेगेटिव = SAFE (LOW); UNKNOWN/UNAVAILABLE को अलग रखा गया है।',
    },
    confusionTitle: {
      en: 'Confusion Matrix & Explicit Abstention Handling',
      hi: 'कन्फ़्यूज़न मैट्रिक्स व अज्ञात (UNKNOWN) श्रेणी',
    },
    categoryTitle: {
      en: 'Sample Size & 10-Category Breakdown (30 Scam / 20 Genuine)',
      hi: 'श्रेणी अनुसार वितरण (30 स्कैम / 20 वास्तविक)',
    },
    failuresTitle: {
      en: 'Inspect Actual False Positives, False Negatives & UNKNOWN Abstentions',
      hi: 'वास्तविक फ़ॉल्स पॉज़िटिव, फ़ॉल्स नेगेटिव व UNKNOWN उदाहरण देखें',
    },
    limitationsTitle: {
      en: '3. Key Limitations & Scope Boundaries',
      hi: '3. प्रमुख सीमाएँ और दायरा',
    },
    limitations: [
      {
        en: 'Manually authored & synthetic: All 50 benchmark messages were hand-crafted using fictional handles and .invalid test links, not live intercepted traffic.',
        hi: 'मैन्युअल व सिंथेटिक डेटा: सभी 50 संदेश काल्पनिक आईडी और .invalid टेस्ट लिंक से बनाए गए हैं, यह लाइव ट्रैफ़िक नहीं है।',
      },
      {
        en: 'Small sample size: 50 examples across 10 categories cannot represent all regional Indian scams, voice calls, or evolving fraud variations.',
        hi: 'सीमित आकार: 50 उदाहरण भारत के सभी क्षेत्रीय स्कैम या नए तरीकों का पूर्ण प्रतिनिधित्व नहीं करते।',
      },
      {
        en: 'Message ML dataset is mainly English: Original corpus comprises 5,160 UCI English SMS rows and 87 deduplicated Hinglish rows, causing mixed_evidence on unfamiliar Indian bank/delivery formats.',
        hi: 'मैसेज ML मुख्यतः अंग्रेज़ी पर आधारित है: मूल डेटा में 5,160 अंग्रेज़ी SMS और केवल 87 हिंग्लिश उदाहरण थे, इसलिए भारतीय बैंक/डिलीवरी संदेशों में कई बार UNKNOWN आता है।',
      },
      {
        en: 'Devanagari relies on deterministic rules: Hindi script detection depends on handcrafted Unicode rules; the statistical ML sub-model reports unsupported_script for Devanagari.',
        hi: 'देवनागरी हिंदी के लिए नियमों पर निर्भरता: देवनागरी जाँच नियम-आधारित है; सांख्यिकीय ML मॉडल देवनागरी को unsupported_script मानता है।',
      },
      {
        en: 'No guarantee against future scams: Attackers constantly invent unseen phrasing, deepfakes, and zero-day social engineering outside current benchmarks.',
        hi: 'भविष्य के स्कैम की गारंटी नहीं: ठग लगातार नए शब्द, वॉइस स्कैम और अनदेखे लिंक बनाते रहते हैं।',
      },
      {
        en: 'LOW severity is not guaranteed safe: Even verified LOW/SAFE outputs reflect only what checks found at scan time; never share OTPs, PINs, or money blindly.',
        hi: 'LOW स्तर का अर्थ 100% सुरक्षित नहीं है: हमेशा स्वतंत्र पुष्टि करें और कभी OTP, PIN या पासवर्ड साझा न करें।',
      },
    ],
    privacyTitle: {
      en: '4. Privacy, Reproducibility & How to Interpret Errors',
      hi: '4. गोपनीयता, पुनरुत्पादन क्षमता व त्रुटियों की समझ',
    },
    privacyBullets: [
      {
        en: 'Fixed evaluation fixtures only: This benchmark uses versioned synthetic fixtures (indian_eval_benchmark_v1.json). No private user messages, uploaded screenshots, or personal scan history are uploaded, stored, or scanned to render this page.',
        hi: 'केवल स्थिर सिंथेटिक टेस्ट डेटा: इस पेज पर कोई भी निजी उपयोगकर्ता संदेश, इतिहास या नेटवर्क कॉल नहीं भेजा जाता।',
      },
      {
        en: 'False Positives (False Alarms): Occur when a genuine security notice mentions risky keywords like "OTP", "PIN", or "KYC" (for example, case in-bank-05). Treat false alarms calmly by checking your official bank app directly.',
        hi: 'फ़ॉल्स पॉज़िटिव (गलत चेतावनी): कभी-कभी बैंक का असली सुरक्षा संदेश जिसमें "OTP" या "KYC" शब्द हों, चेतावनी दे सकता है (जैसे in-bank-05)। शांति से आधिकारिक ऐप से जाँचें।',
      },
      {
        en: 'False Negatives & UNKNOWN: Novel Hinglish/verbal scams without malicious URLs or known keywords may receive SAFE rules paired with UNKNOWN ML disagreement. Never click links or pay merely because rules did not trigger.',
        hi: 'फ़ॉल्स नेगेटिव व UNKNOWN: बिना लिंक वाले नए हिंग्लिश या कॉल-आधारित स्कैम पर नियम न चलने पर भी UNKNOWN संकेत मिल सकता है। केवल नियम न मिलने पर पैसे या OTP न दें।',
      },
    ],
    ctaAnalyze: {
      en: 'Return to Message Analyzer',
      hi: 'संदेश जाँच पर वापस जाएँ',
    },
  },
} as const;

export function pickText(text: { en: string; hi: string }, lang: Language): string {
  return text[lang];
}
