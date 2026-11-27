import type { ScamAwarenessCardData } from '../types/scan';

export const scamAwarenessCards: ScamAwarenessCardData[] = [
  {
    id: 'fake-kyc',
    categoryKey: 'fake_kyc',
    title: { en: 'Fake KYC Update', hi: 'नकली केवाईसी (KYC) अपडेट' },
    badge: { en: 'High Frequency', hi: 'अत्यधिक प्रचलित' },
    explanation: {
      en: 'Fraudsters send urgent messages pretending to be your bank or wallet provider, claiming your account will be frozen unless you update PAN or Aadhaar via a link.',
      hi: 'ठग बैंक या वॉलेट कंपनी बनकर संदेश भेजते हैं कि यदि आपने तुरंत दिए गए लिंक से PAN या आधार KYC अपडेट नहीं किया, तो आपका खाता बंद हो जाएगा।',
    },
    warningSigns: {
      en: [
        'Ultimatums like "blocked in 2 hours" or "suspended tonight".',
        'Look-alike domains ending in .xyz, .top, or hyphenated bank names.',
        'Asking for netbanking passwords, debit card CVV, or OTP on a webpage.',
      ],
      hi: [
        '"2 घंटे में खाता बंद हो जाएगा" जैसी जल्दबाजी और डर दिखाने वाली भाषा।',
        'बैंक के नाम से मिलते-जुलते नकली डोमेन (.xyz, .top आदि)।',
        'वेब पेज पर इंटरनेट बैंकिंग पासवर्ड, कार्ड CVV या OTP मांगना।',
      ],
    },
    howToStaySafe: {
      en: 'Never use an SMS link for KYC. Open your bank’s official mobile app directly or visit a branch.',
      hi: 'KYC के लिए कभी SMS लिंक न खोलें। सीधे बैंक का आधिकारिक ऐप इस्तेमाल करें या शाखा में जाएं।',
    },
    relatedSampleId: 'sbi-kyc',
  },
  {
    id: 'upi-fraud',
    categoryKey: 'upi_fraud',
    title: { en: 'UPI Refund & Collect Fraud', hi: 'UPI रिफंड और कलेक्ट धोखाधड़ी' },
    badge: { en: 'Financial Trap', hi: 'आर्थिक जाल' },
    explanation: {
      en: 'Scammers pretend to send a refund, cashback, or advance payment, then send a UPI "Collect" request or QR code claiming you must enter your PIN to receive money.',
      hi: 'ठग रिफंड, कैशबैक या एडवांस पेमेंट भेजने का झांसा देकर आपसे UPI कलेक्ट रिक्वेस्ट स्वीकार करने या QR स्कैन कर PIN डालने को कहते हैं।',
    },
    warningSigns: {
      en: [
        'Asking you to enter your UPI PIN to receive money.',
        'Sending a payment request link or QR code for an incoming refund.',
        'Domains impersonating NPCI, BHIM, or payment apps.',
      ],
      hi: [
        'पैसे प्राप्त करने के लिए UPI PIN डालने को कहना।',
        'रिफंड के नाम पर पेमेंट रिक्वेस्ट लिंक या QR कोड भेजना।',
        'NPCI, BHIM या पेमेंट ऐप से मिलते-जुलते नकली लिंक।',
      ],
    },
    howToStaySafe: {
      en: 'Remember the golden rule: a UPI PIN is ONLY required to send money—never to receive money.',
      hi: 'हमेशा याद रखें: UPI PIN केवल पैसे भेजने के लिए होता है, पैसे प्राप्त करने के लिए कभी नहीं।',
    },
    relatedSampleId: 'upi-refund',
  },
  {
    id: 'courier-scam',
    categoryKey: 'courier_scam',
    title: { en: 'Courier & Parcel Fee Scams', hi: 'कूरियर और पार्सल शुल्क स्कैम' },
    badge: { en: 'Credential Harvest', hi: 'कार्ड डेटा चोरी' },
    explanation: {
      en: 'Messages claim a parcel could not be delivered due to an incomplete address and ask for a small fee (₹25–₹50) on a fake tracking portal to steal your card details.',
      hi: 'संदेश में दावा किया जाता है कि गलत पते के कारण आपका पार्सल रुका है और डिलीवरी के लिए ₹25–₹50 का छोटा शुल्क देकर कार्ड विवरण भरने को कहा जाता है।',
    },
    warningSigns: {
      en: [
        'Tiny "redelivery" or "customs" fee demands via unknown links.',
        'Tracking links on .top / .icu instead of official indiapost.gov.in or carrier sites.',
        'Threats of parcel return or legal customs detention.',
      ],
      hi: [
        'अनजान लिंक पर ₹25 या ₹50 जैसा छोटा शुल्क भरने का दबाव।',
        'आधिकारिक वेबसाइट के बजाय .top या .icu जैसे संदिग्ध डोमेन।',
        'पार्सल वापस जाने या कस्टम कार्रवाई की धमकी।',
      ],
    },
    howToStaySafe: {
      en: 'Check your tracking number directly on the official courier website or app where you placed the order.',
      hi: 'ट्रैकिंग नंबर की जांच केवल उस आधिकारिक वेबसाइट या ऐप पर करें जहाँ से आपने ऑर्डर किया है।',
    },
    relatedSampleId: 'parcel-held',
  },
  {
    id: 'job-offer',
    categoryKey: 'job_offer',
    title: { en: 'Fake Job & WFH Offers', hi: 'नकली नौकरी और वर्क-फ्रॉम-होम ऑफर' },
    badge: { en: 'Advance Fee', hi: 'अग्रिम शुल्क ठगी' },
    explanation: {
      en: 'Victims are promised high daily income for simple mobile tasks or famous company roles, followed by a "refundable registration/training fee" demand.',
      hi: 'आसान मोबाइल टास्क या बड़ी कंपनी में नौकरी के बदले रोज़ हजारों रुपये कमाने का लालच देकर पंजीकरण या ट्रेनिंग शुल्क मांगा जाता है।',
    },
    warningSigns: {
      en: [
        'Unrealistic daily pay (₹4,000–₹8,000/day) with zero interview.',
        'Demanding any registration, ID card, or security deposit fee.',
        'Using famous brand names inside unofficial domains.',
      ],
      hi: [
        'बिना इंटरव्यू के हर दिन ₹4,000–₹8,000 कमाने का अवास्तविक दावा।',
        'नौकरी शुरू करने से पहले रिफंडेबल फीस या रजिस्ट्रेशन चार्ज मांगना।',
        'मशहूर कंपनियों के नाम वाले नकली वेब लिंक।',
      ],
    },
    howToStaySafe: {
      en: 'Legitimate employers never ask candidates to pay a registration fee. Verify openings only on official career pages.',
      hi: 'असली कंपनियाँ नौकरी देने के लिए कभी फीस नहीं मांगतीं। हमेशा कंपनी के आधिकारिक करियर पेज से जांच करें।',
    },
    relatedSampleId: 'job-offer',
  },
  {
    id: 'lottery-scam',
    categoryKey: 'lottery_scam',
    title: { en: 'Lottery & Jackpot Scams', hi: 'लॉटरी और इनाम के झांसे' },
    badge: { en: 'Greed Lure', hi: 'लालच आधारित ठगी' },
    explanation: {
      en: 'Messages congratulate you on winning a massive cash prize in a contest you never entered, then demand tax, processing fees, or Aadhaar copies to unlock the money.',
      hi: 'किसी अनजान लॉटरी या लकी ड्रॉ में लाखों रुपये जीतने की बधाई दी जाती है और इनाम पाने के लिए प्रोसेसिंग फीस व दस्तावेज़ मांगे जाते हैं।',
    },
    warningSigns: {
      en: [
        'Winning a lottery or TV show draw you never participated in.',
        'Urgent claim deadlines ("before 6 PM today").',
        'Requests for processing fee, GST, or identity documents on WhatsApp.',
      ],
      hi: [
        'ऐसी प्रतियोगिता या लॉटरी में जीत का दावा जिसमें आपने कभी हिस्सा ही नहीं लिया।',
        '"आज शाम 6 बजे से पहले क्लेम करें" जैसी जल्दबाजी।',
        'इनाम के नाम पर प्रोसेसिंग फीस, टैक्स या आधार कार्ड मांगना।',
      ],
    },
    howToStaySafe: {
      en: 'Ignore and block the sender. Never pay money to claim a supposed cash prize.',
      hi: 'ऐसे संदेशों को तुरंत नज़रअंदाज़ करें और भेजने वाले को ब्लॉक करें। किसी इनाम के लिए कभी पैसे न भेजें।',
    },
    relatedSampleId: 'lottery',
  },
  {
    id: 'trai-scam',
    categoryKey: 'trai_scam',
    title: { en: 'TRAI Disconnection Threats', hi: 'TRAI / सिम बंद करने की धमकी' },
    badge: { en: 'Impersonation', hi: 'सरकारी प्रतिरूपण' },
    explanation: {
      en: 'Scammers impersonate TRAI or the Department of Telecom, warning that your mobile number will be disconnected in 2 hours due to illegal usage, trying to coerce you into a call or video "digital arrest".',
      hi: 'ठग TRAI या दूरसंचार विभाग के अधिकारी बनकर धमकी देते हैं कि गैर-कानूनी गतिविधियों के कारण आपका मोबाइल नंबर 2 घंटे में बंद कर दिया जाएगा।',
    },
    warningSigns: {
      en: [
        'Claiming TRAI will disconnect your mobile number in 2 hours.',
        'Instructions to press a digit or call a 10-digit personal mobile number.',
        'Threats of police/cyber cell transfer or "digital arrest" video calls.',
      ],
      hi: [
        '2 घंटे में सिम या मोबाइल नंबर बंद होने की चेतावनी।',
        'कोई नंबर दबाने या किसी निजी 10-अंकीय मोबाइल नंबर पर कॉल करने का निर्देश।',
        'पुलिस या साइबर सेल में केस ट्रांसफर व "डिजिटल अरेस्ट" की धमकी।',
      ],
    },
    howToStaySafe: {
      en: 'TRAI never disconnects individual SIMs or contacts citizens directly for disconnection. Report such calls/SMS on Sanchar Saathi Chakshu.',
      hi: 'TRAI कभी भी व्यक्तिगत ग्राहकों को नंबर बंद करने की कॉल या SMS नहीं भेजता। ऐसे मामलों की रिपोर्ट संचार साथी (चक्षु) पर करें।',
    },
  },
];
