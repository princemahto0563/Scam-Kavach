import type {
  InputMode,
  LocalizedText,
  RedPenCategory,
  RedPenMatch,
  RiskLevel,
  RuleHit,
  ScanRequest,
  ScanResult,
  UrlAnatomy,
} from '../types/scan.ts';
import { computeRiskSeverity } from '../utils/riskSeverity.ts';

interface BrandInfo {
  keyword: string;
  brandName: string;
  officialDomains: string[];
}

const KNOWN_BRANDS: BrandInfo[] = [
  { keyword: 'sbi', brandName: 'State Bank of India (SBI)', officialDomains: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.co'] },
  { keyword: 'yono', brandName: 'SBI YONO', officialDomains: ['sbi.co.in', 'onlinesbi.sbi'] },
  { keyword: 'hdfc', brandName: 'HDFC Bank', officialDomains: ['hdfcbank.com'] },
  { keyword: 'icici', brandName: 'ICICI Bank', officialDomains: ['icicibank.com'] },
  { keyword: 'axis', brandName: 'Axis Bank', officialDomains: ['axisbank.com'] },
  { keyword: 'indiapost', brandName: 'India Post', officialDomains: ['indiapost.gov.in'] },
  { keyword: 'paytm', brandName: 'Paytm', officialDomains: ['paytm.com'] },
  { keyword: 'npci', brandName: 'NPCI / UPI', officialDomains: ['npci.org.in'] },
  { keyword: 'bhim', brandName: 'BHIM UPI', officialDomains: ['bhimupi.org.in', 'npci.org.in'] },
  { keyword: 'amazon', brandName: 'Amazon India', officialDomains: ['amazon.in', 'amazon.com'] },
  { keyword: 'tcs', brandName: 'TCS', officialDomains: ['tcs.com'] },
  { keyword: 'trai', brandName: 'TRAI', officialDomains: ['trai.gov.in'] },
  { keyword: 'kbc', brandName: 'KBC / Sony', officialDomains: ['sonyliv.com'] },
];

const RISKY_TLDS = new Set([
  'xyz',
  'top',
  'icu',
  'pw',
  'buzz',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'work',
  'loan',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'is.gd',
  'cutt.ly',
  'ow.ly',
  'shorturl.at',
]);

const OFFICIAL_SAFE_DOMAINS = new Set([
  'sbi.co.in',
  'onlinesbi.sbi',
  'hdfcbank.com',
  'icicibank.com',
  'axisbank.com',
  'indiapost.gov.in',
  'npci.org.in',
  'bhimupi.org.in',
  'cybercrime.gov.in',
  'sancharsaathi.gov.in',
  'trai.gov.in',
  'rbi.org.in',
  'amazon.in',
  'tcs.com',
  'paytm.com',
  'google.com',
]);

interface PhraseRule {
  id: string;
  pattern: RegExp;
  category: RedPenCategory;
  categoryLabel: LocalizedText;
  severity: 'high' | 'medium';
  points: number;
  whySuspicious: LocalizedText;
  potentialImpact: LocalizedText;
  recommendedAction: LocalizedText;
}

const PHRASE_RULES: PhraseRule[] = [
  {
    id: 'urgent-block-window',
    pattern:
      /\b(?:blocked in \d+ hours?|blocked today|disconn?ected?(?: within \d+ hours?)?|within \d+ hours?|before \d+\s?(?:pm|am)|avoid suspension|suspended today|account band ho jayega|sim band ho jayega|turant update karein)\b|(?:खाता|अकाउंट|सिम|नंबर)\s*(?:\d+\s*घंटे|आज|24\s*घंटे)?\s*(?:में\s*)?(?:बंद\s*हो\s*जाएगा|ब्लॉक\s*हो\s*जाएगा|बंद\s*कर\s*दिया\s*जाएगा|निलंबित\s*होगा)|(?:2\s*घंटे\s*में\s*(?:बंद|ब्लॉक)|आज\s*रात\s*(?:बंद|कटेगी)|बिजली\s*काट\s*दी\s*जाएगी)/giu,
    category: 'urgent_threat',
    categoryLabel: { en: 'Urgent Threat', hi: 'तत्काल धमकी' },
    severity: 'high',
    points: 26,
    whySuspicious: {
      en: 'Creates artificial panic and an impossible deadline so you act without verifying.',
      hi: 'यह वाक्यांश कृत्रिम डर और जल्दबाजी पैदा करता है ताकि आप बिना सोचे-समझे लिंक खोल लें।',
    },
    potentialImpact: {
      en: 'Pressures victims into entering credentials or paying on a fraudulent page.',
      hi: 'घबराहट में व्यक्ति नकली वेबसाइट पर अपनी निजी या बैंकिंग जानकारी दर्ज कर सकता है।',
    },
    recommendedAction: {
      en: 'Pause and check your account status directly inside the official mobile app.',
      hi: 'रुकें और सीधे बैंक या सेवा प्रदाता के आधिकारिक ऐप में जाकर स्थिति की जांच करें।',
    },
  },
  {
    id: 'upi-pin-collect-trap',
    pattern:
      /(?<!never )(?<!do not )(?<!don't )\b(?:approve (?:the )?(?:upi )?collect request|collect request accept[^.]{0,30}pin|enter (?:the |your )?upi pin|upi pin enter karo|upi pin[^.]{0,30}(?:receive money|paise lene)|to receive money|upi pin daalein|paise (?:paane|lene) ke liye(?: upi)? pin)\b|(?:UPI\s*पिन|यूपीआई\s*पिन)\s*(?:डालें|दर्ज\s*करें|दबाएं)|(?:कलेक्ट\s*रिक्वेस्ट\s*(?:स्वीकार|अप्रूव)\s*करें)|(?:रिफंड|कैशबैक|पैसे)\s*(?:पाने|प्राप्त\s*करने)\s*के\s*लिए\s*(?:पिन|QR)/giu,
    category: 'payment_trap',
    categoryLabel: { en: 'Suspicious Payment Request', hi: 'संदिग्ध भुगतान जाल' },
    severity: 'high',
    points: 38,
    whySuspicious: {
      en: 'A UPI PIN is ONLY needed to send money out of your bank account—never to receive refunds or cashback.',
      hi: 'UPI PIN केवल खाते से पैसे भेजने के लिए डाला जाता है; रिफंड या कैशबैक प्राप्त करने के लिए कभी PIN नहीं लगता।',
    },
    potentialImpact: {
      en: 'Entering your UPI PIN authorizes an immediate debit from your bank account.',
      hi: 'PIN डालते ही आपके बैंक खाते से तुरंत पैसे कट जाएंगे।',
    },
    recommendedAction: {
      en: 'Decline any collect request immediately and never enter a UPI PIN to receive money.',
      hi: 'किसी भी कलेक्ट रिक्वेस्ट को तुरंत अस्वीकार करें और पैसे पाने के लिए कभी PIN न डालें।',
    },
  },
  {
    id: 'otp-credential-ask',
    pattern:
      /(?<!never )(?<!do not )(?<!don't )(?<!not )\b(?:(?:verify|share|enter|send) (?:the |your )?(?:\d{1,2}[- ]digit )?otp(?:\s+code)?|otp bhejo|otp share karo)\b|\b(?:pan kyc|expired pan kyc|aadhaar(?: card)?|cvv|kyc update karo)\b|(?:OTP|ओटीपी|पैन|PAN|आधार|केवाईसी|KYC)\s*(?:साझा\s*करें|बताएं|दर्ज\s*करें|भेजें|अपडेट\s*करें|सत्यापित\s*करें)|(?:आधार\s*कॉपी\s*भेजें|केवाईसी\s*अधूरी\s*है)/giu,
    category: 'otp_request',
    categoryLabel: { en: 'OTP / KYC Credential Request', hi: 'OTP / KYC जानकारी की मांग' },
    severity: 'high',
    points: 28,
    whySuspicious: {
      en: 'Banks and legitimate platforms never ask you to verify OTP, PAN KYC, or Aadhaar through random SMS links.',
      hi: 'कोई भी बैंक या संस्था अनजान SMS लिंक के ज़रिए OTP, PAN KYC या आधार अपडेट करने को नहीं कहती।',
    },
    potentialImpact: {
      en: 'Enables account takeover, identity theft, or unauthorized card/netbanking transactions.',
      hi: 'इससे आपका बैंक खाता हैक हो सकता है या आपकी पहचान का दुरुपयोग हो सकता है।',
    },
    recommendedAction: {
      en: 'Never submit OTP, PAN, or Aadhaar details on links received via SMS or WhatsApp.',
      hi: 'SMS या व्हाट्सऐप पर आए किसी भी लिंक पर OTP, PAN या आधार विवरण बिल्कुल न भरें।',
    },
  },
  {
    id: 'fee-advance-trap',
    pattern:
      /\b(?:pay rs\.?\s?\d+[^.]{0,35}(?:fee|charge)|refundable registration fee|redelivery fee|processing fee|registration fee|lottery\s*manager|prize\s*(?:claim|tax|clearance)\s*(?:fee|charge)|file\s*charge|processing\s*charge)\b|(?:रजिस्ट्रेशन\s*(?:फीस|शुल्क)|प्रोसेसिंग\s*(?:फीस|शुल्क)|रिडिलीवरी\s*शुल्क|कस्टम\s*शुल्क|फाइल\s*चार्ज|लॉटरी\s*(?:फीस|टैक्स|चार्ज)|इनाम\s*शुल्क)\s*(?:जमा\s*करें|चुकाएं|भरें|देना\s*होगा)?|(?:₹\s*\d+\s*(?:शुल्क|फीस)\s*(?:भरें|जमा\s*करें))/giu,
    category: 'payment_trap',
    categoryLabel: { en: 'Advance Fee / Card Trap', hi: 'अग्रिम शुल्क / कार्ड जाल' },
    severity: 'high',
    points: 28,
    whySuspicious: {
      en: 'Fraudsters ask for small "redelivery", "processing", "file charge", or "refundable registration" fees to harvest card details or steal advance payments.',
      hi: 'ठग छोटे रिडिलीवरी, प्रोसेसिंग, फाइल चार्ज या रिफंडेबल रजिस्ट्रेशन शुल्क के बहाने कार्ड की जानकारी चुराते हैं या अग्रिम पैसे ठगते हैं।',
    },
    potentialImpact: {
      en: 'Direct financial loss and theft of debit/credit card CVV and OTP.',
      hi: 'सीधा आर्थिक नुकसान और डेबिट/क्रेडिट कार्ड की संवेदनशील जानकारी चोरी होने का खतरा।',
    },
    recommendedAction: {
      en: 'Never pay upfront fees for jobs, prizes, or courier re-delivery through unverified links.',
      hi: 'नौकरी, इनाम या कूरियर डिलीवरी के लिए अनजान लिंक पर कोई भी शुल्क न चुकाएं।',
    },
  },
  {
    id: 'reward-lottery-lure',
    pattern:
      /\b(?:mega jackpot alert|won\s+(?:the\s+)?prize(?:\s+of)?|(?:have|heve)\s+won|won\s+(?:rs\.?|inr)?\s*[\d,.]+|lucky\s*draw|collect\s*(?:your\s*)?prize|claim\s*(?:your\s*)?prize(?:\s*money)?|earn\s+(?:rs\.?|inr)?\s*[\d,]+\s*daily|congratulations!|congratulations(?=\s+(?:you|on\s+(?:winning|your\s+win)|kbc|kaun\s*banega|lottery|winner|win))|lottery\s*winner[s']?|you\s*(?:could\s*be|are)\s*the\s*winner|free\s+iphone|win\s+(?:an?\s+)?iphone(?:\s*\d+)?|iphone\s*\d+[^.\n]{0,35}(?:winner|win|prize|claim|free|gift)|aap\s*(?:j|i)eet\s*(?:chuke|gaye)\s*(?:hain|ho)|(?:rs\.?|inr|rupay[ae]?)\s*25[,. ]?00[,. ]?000|25[,. ]00[,. ]?000(?:\/-)?|25\s*(?:lakh|lacs)\s*(?:lottery|prize|winner)?|lottery\s*jeeti|inam\s*claim\s*karo)\b|(?:₹\s*25[,. ]?00[,. ]?000|रुपया\s*25[,. ]?00[,. ]?000(?:\/-)?|25\s*लाख\s*(?:रुपये|₹|का\s*इनाम|की\s*लॉटरी)?|आप\s*जीते\s*हैं|लॉटरी\s*(?:जीती|विजेता|से\s*जीते|का\s*लॉटरी)?|करोड़पति\s*(?:विजेता|लॉटरी)|लकी\s*ड्रॉ\s*(?:में\s*)?(?:जीते|विजेता)|इनाम\s*(?:की\s*राशि|क्लेम\s*करें)|बधाई\s*हो[^.\n]{0,45}(?:केबीसी|कौन\s*बनेगा|लॉटरी|इनाम|विजेता|जीता|जीते|करोड़पति)|रोज़\s*[\d,]+\s*(?:रुपये|₹)\s*कमाएं|घर\s*बैठे\s*(?:हजारों|लाखों)\s*कमाएं)/giu,
    category: 'reward_lure',
    categoryLabel: { en: 'Reward / Lottery Manipulation', hi: 'इनाम / लॉटरी का लालच' },
    severity: 'high',
    points: 32,
    whySuspicious: {
      en: 'Unrealistic daily earnings, ₹25,00,000 KBC lottery jackpots, or iPhone/prize wins from contests you never entered are classic social-engineering lures.',
      hi: 'बिना हिस्सा लिए ₹25,00,000 की KBC लॉटरी, iPhone उपहार या रोज़ हजारों कमाने का वादा एक आम ठगी का तरीका है।',
    },
    potentialImpact: {
      en: 'Tricks victims into paying repeated "tax/processing/file" charges or handing over identity documents.',
      hi: 'व्यक्ति टैक्स, फाइल चार्ज या प्रोसेसिंग शुल्क के नाम पर बार-बार पैसे भेजकर ठगी का शिकार बन सकता है।',
    },
    recommendedAction: {
      en: 'Ignore unsolicited prize, lottery, or giveaway messages and block the sender.',
      hi: 'बिना मांगे आए इनाम, लॉटरी या मुफ्त उपहार के संदेशों को अनदेखा करें और भेजने वाले को ब्लॉक करें।',
    },
  },
  {
    id: 'digital-arrest-coercion',
    pattern:
      /\b(?:digital arrest|cyber cell warrant|arrest warrant issued|police verification call)\b|(?:डिजिटल\s*अरेस्ट|साइबर\s*सेल\s*वारंट|गिरफ्तारी\s*वारंट|वीडियो\s*कॉल\s*पर\s*जांच)/giu,
    category: 'urgent_threat',
    categoryLabel: { en: 'Coercion / Digital Arrest Threat', hi: 'डिजिटल अरेस्ट / गिरफ्तारी की धमकी' },
    severity: 'high',
    points: 34,
    whySuspicious: {
      en: 'Indian police, cyber cell, and TRAI never conduct "digital arrests" or demand video-call compliance.',
      hi: 'भारतीय पुलिस, साइबर सेल या TRAI कभी भी "डिजिटल अरेस्ट" नहीं करते और न ही वीडियो कॉल पर जांच करते हैं।',
    },
    potentialImpact: {
      en: 'Victims are isolated via video calls and coerced into transferring large sums to "safe" fraud accounts.',
      hi: 'ठग वीडियो कॉल पर डराकर पीड़ित से लाखों रुपये नकली खातों में ट्रांसफर करवा लेते हैं।',
    },
    recommendedAction: {
      en: 'Disconnect immediately and verify with your local police station or call 1930.',
      hi: 'तुरंत कॉल काटें और नजदीकी पुलिस थाने या 1930 पर संपर्क करें।',
    },
  },
  {
    id: 'impersonation-cues',
    pattern:
      /\b(?:dear sbi customer|india post notice|trai notice|amazon\/tcs|electricity\s*(?:officer|office|department|board)|bill\s*(?:was\s*)?not\s*updated|kbc\s*(?:lucky draw|lottery|winner[s']?|head\s*office|department|official|manager|prize)|kaun\s*banega\s*cror(?:e)?pati|kon\s*banega\s*cror(?:e)?pati|all\s*(?:india\s*)?sim\s*card(?:\s*lucky\s*draw)?|(?:state\s*bank\s*of\s*ind(?:ia|iq|a)|sbi)[^.\n]{0,80}(?:congratulations|lottery|winner|prize|kbc|cror(?:e)?pati|whatsapp)|(?:congratulations|lottery|winner|prize|kbc|cror(?:e)?pati|whatsapp)[^.\n]{0,80}(?:state\s*bank\s*of\s*ind(?:ia|iq|a)|sbi)|held at customs|incomplete address)\b|(?:TRAI\s*सूचना|दूरसंचार\s*विभाग\s*सूचना|इंडिया\s*पोस्ट\s*सूचना|बिजली\s*(?:अधिकारी|विभाग|बिल\s*अपडेट)|कौन\s*बनेगा\s*करोड़पति|केबीसी\s*(?:लॉटरी|ऑफिस|इनाम|डिपार्टमेंट)?|स्टेट\s*बैंक\s*ऑफ\s*इंडिया[^.\n]{0,50}(?:लॉटरी|इनाम|व्हाट्सऐप)|कस्टम\s*(?:विभाग\s*)?द्वारा\s*रोका|अधूरा\s*पता)/giu,
    category: 'impersonation',
    categoryLabel: { en: 'Institutional Impersonation', hi: 'सरकारी / बैंक / शो प्रतिरूपण' },
    severity: 'medium',
    points: 24,
    whySuspicious: {
      en: 'Uses trusted public banks, TV shows (like KBC), or agencies to borrow false authority without official verification.',
      hi: 'भरोसा जीतने के लिए बैंक (SBI), प्रसिद्ध टीवी शो (KBC), इंडिया पोस्ट या TRAI के नाम का नकली इस्तेमाल किया गया है।',
    },
    potentialImpact: {
      en: 'Lowers user skepticism so they trust a malicious link, QR code, or phone instruction.',
      hi: 'लोग असली संस्था या शो समझकर धोखे से फर्जी लिंक, QR कोड या फ़ोन निर्देश पर भरोसा कर लेते हैं।',
    },
    recommendedAction: {
      en: 'Verify directly on the organization’s official .gov.in / official app portal rather than trusting the message or poster.',
      hi: 'संदेश या पोस्टर पर भरोसा करने के बजाय संस्था की आधिकारिक वेबसाइट या ऐप पर स्वयं पुष्टि करें।',
    },
  },
  {
    id: 'whatsapp-contact-trap',
    pattern:
      /\b(?:whatsapp\s*(?:call\s*only|only|no\.?|number|helpline|manager|chat\s*only)|only\s*whatsapp(?:\s*(?:call|contact|chat|message|no\.?|number))?|only\s*(?:call|contact)\s*(?:on\s*)?whatsapp|contact\s*(?:us\s*)?(?:on\s*)?whatsapp\s*(?:only|number)|(?:kbc|lottery|winner[s']?|prize)[^.\n]{0,40}\bwhatsapp\s*(?:call|no\.?|number|helpline))\b|(?:केवल\s*व्हाट्सऐप(?:\s*कॉल)?|व्हाट्सऐप\s*(?:नंबर|कॉल|मैसेज\s*करें|पर\s*संपर्क))/giu,
    category: 'account_verification',
    categoryLabel: { en: 'WhatsApp-Only Contact Pressure', hi: 'केवल व्हाट्सऐप संपर्क दबाव' },
    severity: 'medium',
    points: 24,
    whySuspicious: {
      en: 'Genuine banks, TV shows, and government bodies never handle prize claims or official support exclusively over unofficial WhatsApp numbers.',
      hi: 'असली बैंक, टीवी शो या सरकारी विभाग कभी भी केवल निजी व्हाट्सऐप कॉल/नंबर के जरिए इनाम या खाता सहायता नहीं करते।',
    },
    potentialImpact: {
      en: 'Shifts victims onto unmonitored WhatsApp calls where scammers demand fees, OTPs, or QR scans.',
      hi: 'पीड़ित को निजी व्हाट्सऐप कॉल पर ले जाकर ठग फाइल चार्ज, OTP या QR स्कैन की मांग करते हैं।',
    },
    recommendedAction: {
      en: 'Never call unverified WhatsApp numbers from forwarded posters; verify through official websites only.',
      hi: 'फॉरवर्ड पोस्टर पर दिए किसी भी अनजान व्हाट्सऐप नंबर पर कॉल न करें; केवल आधिकारिक वेबसाइट से पुष्टि करें।',
    },
  },
  {
    id: 'qr-prize-trap',
    pattern:
      /\b(?:scan\s*(?:the|this)?\s*qr(?:\s*code)?\s*(?:to|and)?\s*(?:claim|win|get|receive|unlock)|(?:prize|reward|gift|iphone|winner|lottery|cashback|money|bonus)\b[^.\n]{0,55}\bqr(?:\s*code)?\b|\bqr(?:\s*code)?\b[^.\n]{0,55}\b(?:claim|win|winner|prize|reward|iphone|gift|lottery|cashback|bonus))\b|(?:(?:QR|क्यूआर)\s*(?:कोड)?[^.\n]{0,45}(?:इनाम|जीतें|क्लेम|स्कैन\s*करके\s*जीतें|गिफ्ट))/giu,
    category: 'payment_trap',
    categoryLabel: { en: 'QR Code Prize / Claim Lure', hi: 'QR कोड इनाम / क्लेम जाल' },
    severity: 'high',
    points: 28,
    whySuspicious: {
      en: 'Scam posters and giveaway popups embed QR codes promising phones, cashbacks, or prizes to redirect to phishing sites or trigger UPI debit authorizations.',
      hi: 'नकली इनाम पोस्टर और विज्ञापन QR कोड दिखाकर उपयोगकर्ता को फ़िशिंग वेबसाइट पर ले जाते हैं या UPI से पैसे कटवा लेते हैं।',
    },
    potentialImpact: {
      en: 'Can route victims to credential-stealing web pages or trick them into paying scammers while expecting a reward.',
      hi: 'इससे उपयोगकर्ता फर्जी वेबसाइट पर जा सकता है या इनाम पाने के भ्रम में खुद पैसे गंवा बैठता है।',
    },
    recommendedAction: {
      en: 'Never scan an unverified QR code to win or receive money; remember QR scans only authorize outgoing payments or unknown URLs.',
      hi: 'इनाम या पैसे पाने के लिए कभी भी अनजान QR कोड स्कैन न करें।',
    },
  },
  {
    id: 'unusual-verification-cta',
    pattern:
      /\b(?:update immediately|cashback alert|shortlisted for|press 9|call cyber cell|click link below|verify your details|contact\s*(?:on\s*)?whatsapp|call\s*(?:on\s*)?whatsapp|please\s*collect\s*your\s*prize|urgent\s*follow\s*the\s*company\s*rules(?:\s*and\s*regulations)?|send\s*(?:your\s*)?(?:lottery\s*number|bank\s*details|aadhaar))\b|(?:तुरंत\s*अपडेट\s*करें|नीचे\s*दिए\s*लिंक\s*पर\s*क्लिक\s*करें|9\s*दबाएं|अभी\s*सत्यापित\s*करें|लॉटरी\s*नंबर\s*भेजें)/giu,
    category: 'account_verification',
    categoryLabel: { en: 'Unusual Action Prompt', hi: 'संदिग्ध कार्यवाही निर्देश' },
    severity: 'medium',
    points: 18,
    whySuspicious: {
      en: 'Pushes the recipient to click or call immediately outside normal verified customer support workflows.',
      hi: 'ग्राहक को सामान्य सुरक्षित प्रक्रिया के बाहर तुरंत क्लिक या कॉल करने के लिए उकसाता है।',
    },
    potentialImpact: {
      en: 'Redirects you into a scammer-controlled website or call center.',
      hi: 'यह आपको ठगों द्वारा नियंत्रित वेबसाइट या फर्जी कॉल सेंटर तक ले जा सकता है।',
    },
    recommendedAction: {
      en: 'Use only official customer-care numbers printed on your card or official website.',
      hi: 'केवल बैंक कार्ड के पीछे या आधिकारिक वेबसाइट पर दिए गए नंबर का ही उपयोग करें।',
    },
  },
];

// Matches explicit http(s)://, www., OR bare domain+known TLD paths while ignoring numbers like Rs.25
const URL_REGEX =
  /(?:https?:\/\/[^\s<>"')]+|www\.[^\s<>"')]+|\b(?:[a-z0-9-]+\.)+(?:co\.in|gov\.in|org\.in|ac\.in|net\.in|com|in|org|net|xyz|top|icu|pw|buzz|click|tk|ml|ga|cf|gq|ly|gd|io|me|info|biz|sbi)(?:\/[^\s<>"')]*)?)/gi;

function stripTrailingPunctuation(raw: string): string {
  return raw.replace(/[.,;:!?)]+$/, '');
}

export function detectInputType(text: string): InputMode {
  const trimmed = text.trim();
  if (!trimmed) return 'empty';
  const urls = trimmed.match(URL_REGEX);
  if (!urls || urls.length === 0) return 'message';
  const withoutUrls = trimmed.replace(URL_REGEX, '').trim();
  return withoutUrls.length < 6 ? 'url' : 'mixed';
}

function splitHostParts(hostname: string): {
  subdomain: string | null;
  registeredDomain: string;
  tld: string;
  isIpHost: boolean;
} {
  const cleanHost = hostname.toLowerCase();
  const isIpV4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(cleanHost);
  if (isIpV4) {
    return { subdomain: null, registeredDomain: cleanHost, tld: 'IPv4', isIpHost: true };
  }

  const parts = cleanHost.split('.').filter(Boolean);
  if (parts.length < 2) {
    return { subdomain: null, registeredDomain: cleanHost, tld: '', isIpHost: false };
  }

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  const isCompoundTld =
    parts.length >= 3 && ['co.in', 'gov.in', 'org.in', 'ac.in', 'net.in'].includes(lastTwo);

  if (isCompoundTld) {
    const tld = lastTwo;
    const registeredDomain = parts[parts.length - 3];
    const subdomain = parts.length > 3 ? parts.slice(0, parts.length - 3).join('.') : null;
    return { subdomain, registeredDomain, tld, isIpHost: false };
  }

  const tld = parts[parts.length - 1];
  const registeredDomain = parts[parts.length - 2];
  const subdomain = parts.length > 2 ? parts.slice(0, parts.length - 2).join('.') : null;
  return { subdomain, registeredDomain, tld, isIpHost: false };
}

function analyzeSingleUrl(rawInputUrl: string): {
  anatomy: UrlAnatomy;
  urlRules: RuleHit[];
  urlAnnotation: Omit<RedPenMatch, 'indexNumber'> | null;
} {
  const cleaned = stripTrailingPunctuation(rawInputUrl);
  const hasExplicitScheme = /^https?:\/\//i.test(cleaned);
  const normalizedForParse = hasExplicitScheme ? cleaned : `https://${cleaned}`;
  let parsed: URL;

  try {
    parsed = new URL(normalizedForParse);
  } catch {
    const malformedRule: RuleHit = {
      id: 'url-malformed',
      name: { en: 'Malformed / Obfuscated URL', hi: 'अस्पष्ट या टूटा हुआ लिंक' },
      source: 'url',
      severity: 'medium',
      points: 22,
      explanation: {
        en: 'The URL syntax is malformed or incomplete, which can occur in broken or obfuscated links.',
        hi: 'इस लिंक की बनावट अधूरी या असामान्य है, जो संदिग्ध या छिपे हुए लिंक में देखी जाती है।',
      },
    };
    return {
      anatomy: {
        rawUrl: cleaned,
        scheme: 'unknown',
        subdomain: null,
        registeredDomain: cleaned,
        tld: '',
        path: '/',
        suspiciousParams: [],
        isIpHost: false,
        isPunycode: cleaned.includes('xn--'),
        isShortener: false,
        isHttpOnly: false,
        hasApkExtension: cleaned.toLowerCase().includes('.apk'),
        notes: [
          {
            en: 'Malformed or obfuscated URL structure.',
            hi: 'अस्पष्ट या असामान्य लिंक संरचना।',
          },
        ],
      },
      urlRules: [malformedRule],
      urlAnnotation: {
        id: `url-${cleaned}`,
        phrase: cleaned,
        startIndex: -1,
        endIndex: -1,
        category: 'fake_domain',
        categoryLabel: { en: 'Malformed Link', hi: 'असामान्य लिंक' },
        whySuspicious: malformedRule.explanation,
        potentialImpact: {
          en: 'Malformed links may disguise redirection tricks or copy-paste tampering.',
          hi: 'असामान्य लिंक में रीडायरेक्ट या धोखेबाज़ी छिपी हो सकती है।',
        },
        recommendedAction: {
          en: 'Do not attempt to fix or open incomplete links from unknown senders.',
          hi: 'अनजान स्रोत से आए अधूरे लिंक को सुधारने या खोलने की कोशिश न करें।',
        },
        severity: 'medium',
      },
    };
  }

  const scheme = hasExplicitScheme ? parsed.protocol.replace(':', '') : 'unspecified';
  const hostname = parsed.hostname.toLowerCase();
  const { subdomain, registeredDomain, tld, isIpHost } = splitHostParts(hostname);
  const fullRootDomain = tld && !isIpHost ? `${registeredDomain}.${tld}` : hostname;
  const isOfficialSafe = OFFICIAL_SAFE_DOMAINS.has(fullRootDomain);
  const isHttpOnly = hasExplicitScheme && scheme === 'http';
  const isPunycode = hostname.includes('xn--');
  const isShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(fullRootDomain);
  const hasApkExtension = parsed.pathname.toLowerCase().endsWith('.apk');
  const isRiskyTld = RISKY_TLDS.has(tld);

  const suspiciousParams: string[] = [];
  parsed.searchParams.forEach((value, key) => {
    if (
      /redirect|next|token|otp|pin|code|verify|id|reward|auth/i.test(key) ||
      value.includes('http')
    ) {
      suspiciousParams.push(`${key}=${value}`);
    }
  });

  let matchedBrand: BrandInfo | undefined;
  if (!isOfficialSafe) {
    const combinedTarget = `${hostname}${parsed.pathname}`.toLowerCase();
    matchedBrand = KNOWN_BRANDS.find((b) => combinedTarget.includes(b.keyword));
  }

  const urlRules: RuleHit[] = [];
  const notes: LocalizedText[] = [];

  if (isIpHost) {
    urlRules.push({
      id: 'url-ip-host',
      name: { en: 'Raw IP Address Host', hi: 'सीधे IP पते वाला लिंक' },
      source: 'url',
      severity: 'high',
      points: 38,
      explanation: {
        en: 'Legitimate banks and government portals never serve login pages from a raw IP address.',
        hi: 'असली बैंक या सरकारी वेबसाइटें कभी भी सीधे नंबर वाले IP पते पर लॉगिन पेज नहीं चलातीं।',
      },
    });
    notes.push({
      en: 'Uses raw IP address instead of registered domain.',
      hi: 'पंजीकृत डोमेन के बजाय कच्चे IP पते का उपयोग।',
    });
  }

  if (isPunycode) {
    urlRules.push({
      id: 'url-punycode',
      name: { en: 'Punycode Homograph (xn--)', hi: 'प्यूनीकोड नकली अक्षर (xn--)' },
      source: 'url',
      severity: 'high',
      points: 38,
      explanation: {
        en: 'Uses Punycode (xn--) encoding often abused to disguise foreign look-alike characters as trusted brands.',
        hi: 'इसमें xn-- प्यूनीकोड एन्कोडिंग है, जिसका उपयोग अक्सर मिलते-जुलते विदेशी अक्षरों से नकली डोमेन बनाने में होता है।',
      },
    });
    notes.push({
      en: 'Contains xn-- Punycode encoding.',
      hi: 'इसमें xn-- प्यूनीकोड एन्कोडिंग मौजूद है।',
    });
  }

  if (hasApkExtension) {
    urlRules.push({
      id: 'url-apk-download',
      name: { en: 'Android APK Sideload Link', hi: 'खतरनाक Android APK लिंक' },
      source: 'url',
      severity: 'high',
      points: 42,
      explanation: {
        en: 'Direct .apk downloads outside Google Play Store are a major vector for OTP-stealing malware.',
        hi: 'Google Play Store के बाहर .apk ऐप डाउनलोड करवाना OTP चुराने वाले मैलवेयर का बड़ा तरीका है।',
      },
    });
    notes.push({
      en: 'Points directly to an Android .apk installer.',
      hi: 'सीधे Android .apk फ़ाइल डाउनलोड की ओर इशारा करता है।',
    });
  }

  if (matchedBrand) {
    urlRules.push({
      id: 'url-brand-impersonation',
      name: {
        en: `Look-Alike Brand Impersonation (${matchedBrand.brandName})`,
        hi: `नकली ब्रांड प्रतिरूपण (${matchedBrand.brandName})`,
      },
      source: 'url',
      severity: 'high',
      points: 36,
      explanation: {
        en: `Contains "${matchedBrand.keyword}" inside an unofficial domain (${fullRootDomain}) instead of ${matchedBrand.officialDomains[0]}.`,
        hi: `असली डोमेन (${matchedBrand.officialDomains[0]}) के बजाय नकली डोमेन (${fullRootDomain}) में "${matchedBrand.keyword}" नाम का उपयोग किया गया है।`,
      },
    });
    notes.push({
      en: `Impersonates ${matchedBrand.brandName}; official site is ${matchedBrand.officialDomains[0]}.`,
      hi: `${matchedBrand.brandName} की नकल करता है; असली साइट ${matchedBrand.officialDomains[0]} है।`,
    });
  }

  if (isRiskyTld && !isOfficialSafe) {
    urlRules.push({
      id: 'url-risky-tld',
      name: { en: `High-Risk Disposable TLD (.${tld})`, hi: `संदिग्ध सस्ता डोमेन एक्सटेंशन (.${tld})` },
      source: 'url',
      severity: 'medium',
      points: 22,
      explanation: {
        en: `Disposable TLDs like .${tld} are heavily abused for temporary phishing pages.`,
        hi: `.${tld} जैसे सस्ते और अस्थायी डोमेन एक्सटेंशन का उपयोग फिशिंग वेबसाइटों में बहुत अधिक होता है।`,
      },
    });
    notes.push({
      en: `Uses .${tld}, frequently seen in disposable scam links.`,
      hi: `अस्थायी स्कैम लिंक में प्रचलित .${tld} एक्सटेंशन।`,
    });
  }

  if (
    !isOfficialSafe &&
    matchedBrand &&
    /\/(login|verify|kyc|signin|update|refund|claim|reward|pay)/i.test(parsed.pathname)
  ) {
    urlRules.push({
      id: 'url-credential-path',
      name: { en: 'Credential / KYC Harvesting Path', hi: 'लॉगिन / KYC डेटा चोरी वाला पाथ' },
      source: 'url',
      severity: 'high',
      points: 24,
      explanation: {
        en: `Combines a look-alike domain with a sensitive action path (${parsed.pathname}).`,
        hi: `नकली डोमेन के साथ संवेदनशील लॉगिन या सत्यापन पाथ (${parsed.pathname}) जोड़ा गया है।`,
      },
    });
    notes.push({
      en: `Contains sensitive path "${parsed.pathname}" on an unofficial domain.`,
      hi: `अनौपचारिक डोमेन पर संवेदनशील पाथ "${parsed.pathname}" मौजूद है।`,
    });
  }

  if (isShortener) {
    urlRules.push({
      id: 'url-shortener',
      name: { en: 'Obfuscated Shortened Link', hi: 'छिपा हुआ छोटा लिंक (Shortener)' },
      source: 'url',
      severity: 'medium',
      points: 26,
      explanation: {
        en: 'URL shorteners hide the final destination domain until clicked.',
        hi: 'छोटे किए गए लिंक असली गंतव्य वेबसाइट को तब तक छिपाकर रखते हैं जब तक आप क्लिक न करें।',
      },
    });
    notes.push({
      en: 'Shortened URL conceals real destination.',
      hi: 'छोटा लिंक असली वेबसाइट का पता छिपाता है।',
    });
  }

  if (isHttpOnly && !isOfficialSafe) {
    urlRules.push({
      id: 'url-http-insecure',
      name: { en: 'Unencrypted HTTP Link', hi: 'असुरक्षित HTTP कनेक्शन' },
      source: 'url',
      severity: 'medium',
      points: 18,
      explanation: {
        en: 'Uses plain http:// without TLS encryption—no legitimate bank login uses unencrypted HTTP.',
        hi: 'यह बिना सुरक्षा प्रमाणपत्र (HTTP) का उपयोग करता है—कोई भी असली बैंक असुरक्षित HTTP का उपयोग नहीं करता।',
      },
    });
    notes.push({
      en: 'Unencrypted http:// protocol.',
      hi: 'बिना एन्क्रिप्शन वाला http:// प्रोटोकॉल।',
    });
  }

  if (subdomain && subdomain.split('.').length >= 2 && !isOfficialSafe) {
    urlRules.push({
      id: 'url-deep-subdomain',
      name: { en: 'Multi-Level Subdomain Nesting', hi: 'जटिल और बहु-स्तरीय सबडोमेन' },
      source: 'url',
      severity: 'medium',
      points: 18,
      explanation: {
        en: 'Uses stacked subdomains to push the true root domain to the right and mislead mobile readers.',
        hi: 'मोबाइल स्क्रीन पर असली डोमेन को छिपाने के लिए कई सबडोमेन जोड़े गए हैं।',
      },
    });
  }

  if (
    !isOfficialSafe &&
    ((/^\/(?:win|prize|claim|reward|bonus|lucky|giveaway|gift|offer|qr)(?:\/|$)/i.test(
      parsed.pathname
    ) &&
      (Boolean(parsed.search) || hostname.split('.').length >= 3)) ||
      (suspiciousParams.length >= 1 &&
        /redirect|token|otp|verify|reward|claim|ctrack|tid/i.test(parsed.search) &&
        parsed.search.length >= 24))
  ) {
    urlRules.push({
      id: 'url-lure-tracking',
      name: { en: 'Tracked Prize / Redirect Lure URL', hi: 'इनाम पथ / ट्रैकिंग रीडायरेक्ट लिंक' },
      source: 'url',
      severity: 'medium',
      points: 26,
      explanation: {
        en: `Uses a giveaway/redirect path ("${parsed.pathname || '/'}") paired with campaign tracking query parameters on an unverified domain.`,
        hi: `अनौपचारिक डोमेन पर इनाम/रीडायरेक्ट पथ ("${parsed.pathname || '/'}") के साथ लंबे ट्रैकिंग पैरामीटर जुड़े हैं।`,
      },
    });
    notes.push({
      en: 'Unverified prize/claim path with opaque tracking parameters.',
      hi: 'अपारदर्शी ट्रैकिंग पैरामीटर के साथ संदिग्ध इनाम पथ।',
    });
  }

  const hasUrlDanger = urlRules.length > 0;

  return {
    anatomy: {
      rawUrl: cleaned,
      scheme,
      subdomain,
      registeredDomain,
      tld,
      path: `${parsed.pathname}${parsed.search}`,
      suspiciousParams,
      isIpHost,
      isPunycode,
      isShortener,
      isHttpOnly,
      hasApkExtension,
      impersonatedBrand: matchedBrand?.brandName,
      legitimateDomain: matchedBrand?.officialDomains[0],
      notes,
    },
    urlRules,
    urlAnnotation: hasUrlDanger
      ? {
          id: `url-${cleaned}`,
          phrase: cleaned,
          startIndex: -1,
          endIndex: -1,
          category: hasApkExtension ? 'malware_link' : 'fake_domain',
          categoryLabel: hasApkExtension
            ? { en: 'Malicious APK Link', hi: 'खतरनाक APK लिंक' }
            : { en: 'Suspicious / Fake Domain', hi: 'नकली या संदिग्ध डोमेन' },
          whySuspicious:
            urlRules[0]?.explanation ?? {
              en: 'This URL displays structural indicators common in phishing links.',
              hi: 'इस लिंक की संरचना फिशिंग वेबसाइटों से मिलती-जुलती है।',
            },
          potentialImpact: {
            en: 'Opening this link can lead to credential harvesting, fake payment checkout, or malware.',
            hi: 'इसे खोलने पर आप फर्जी लॉगिन पेज, भुगतान जाल या मैलवेयर के शिकार हो सकते हैं।',
          },
          recommendedAction: matchedBrand
            ? {
                en: `Do not open this link. Visit the official site (${matchedBrand.officialDomains[0]}) directly in your browser.`,
                hi: `यह लिंक न खोलें। सीधे आधिकारिक वेबसाइट (${matchedBrand.officialDomains[0]}) पर जाएं।`,
              }
            : {
                en: 'Do not open unverified links received in unsolicited messages.',
                hi: 'अनजान संदेशों में आए किसी भी असत्यापित लिंक को न खोलें।',
              },
          severity: urlRules.some((r) => r.severity === 'high') ? 'high' : 'medium',
        }
      : null,
  };
}

function inferScamCategory(input: string, urlList: UrlAnatomy[]): { key: string; label: LocalizedText } {
  const lower = input.toLowerCase();
  if (
    /lottery|jackpot|\bkbc\b|kaun\s*banega\s*crorepati|crorepati|lucky\s*draw|won\s*(?:rs|inr|₹)|you\s*(?:could\s*be|are)\s*the\s*winner|iphone[^.\n]{0,30}(?:winner|win|prize|claim)|लॉटरी|लकी\s*ड्रॉ|कौन\s*बनेगा\s*करोड़पति|करोड़पति|केबीसी|इनाम|जैकपॉट/.test(
      lower
    )
  ) {
    return { key: 'lottery_scam', label: { en: 'Lottery Scam', hi: 'लॉटरी स्कैम' } };
  }
  if (/upi|cashback|collect request|npci|bhim|यूपीआई|कलेक्ट\s*रिक्वेस्ट|कैशबैक/.test(lower)) {
    return { key: 'upi_fraud', label: { en: 'UPI Fraud', hi: 'UPI धोखाधड़ी' } };
  }
  if (/kyc|pan|yono|sbi|hdfc|icici|account will be blocked|केवाईसी|पैन|खाता\s*(?:\d+\s*घंटे\s*में\s*)?बंद/.test(lower)) {
    return { key: 'fake_kyc', label: { en: 'Fake KYC', hi: 'नकली KYC' } };
  }
  if (/parcel|courier|india post|customs|redelivery|पार्सल|कूरियर|इंडिया\s*पोस्ट|कस्टम/.test(lower)) {
    return { key: 'courier_scam', label: { en: 'Courier Scam', hi: 'कूरियर स्कैम' } };
  }
  if (/job|wfh|shortlisted|earn rs|registration fee|नौकरी|घर\s*बैठे|रजिस्ट्रेशन\s*फीस/.test(lower)) {
    return { key: 'job_offer', label: { en: 'Fake Job Offer', hi: 'नकली नौकरी ऑफर' } };
  }
  if (/electricity|power\s*(?:supply|cut|disconn?ect)|बिजली/.test(lower)) {
    return { key: 'utility_scam', label: { en: 'Electricity Cutoff Scam', hi: 'बिजली कनेक्शन स्कैम' } };
  }
  if (/trai|sim|disconn?ected|cyber cell|दूरसंचार|सिम\s*बंद|डिजिटल\s*अरेस्ट/.test(lower)) {
    return { key: 'trai_scam', label: { en: 'TRAI Threat', hi: 'TRAI धमकी' } };
  }
  if (urlList.length > 0 && urlList.some((u) => u.notes.length > 0)) {
    return { key: 'phishing_url', label: { en: 'Phishing Link', hi: 'फ़िशिंग लिंक' } };
  }
  return { key: 'suspicious_general', label: { en: 'Suspicious Message', hi: 'संदिग्ध संदेश' } };
}

/**
 * Diminishing-returns calibrated aggregation:
 * - Strongest rule contributes 100%
 * - 2nd strongest contributes 60%
 * - 3rd strongest contributes 38%
 * - Remaining corroborating rules contribute 18% each
 * Capped at 96 so rule heuristics never claim 100% certainty.
 */
function calculateCalibratedRiskScore(ruleHits: RuleHit[]): number {
  if (ruleHits.length === 0) return 0;
  const sorted = [...ruleHits].sort((a, b) => b.points - a.points);
  const weights = [1.0, 0.6, 0.38];
  let total = 0;

  sorted.forEach((hit, index) => {
    const multiplier = index < weights.length ? weights[index] : 0.18;
    total += hit.points * multiplier;
  });

  return Math.min(96, Math.round(total));
}

export function analyzeInputSync(request: ScanRequest, isDemoRecord = false): ScanResult {
  const text = request.input.trim();
  const inputType = detectInputType(text);
  const matchedUrls = text.match(URL_REGEX) ?? [];
  const rawUrls =
    matchedUrls.length > 0 ? matchedUrls : (text.match(/https?:\/\/[^\s]*/gi) ?? []);

  const urlAnatomyList: UrlAnatomy[] = [];
  const allRules: RuleHit[] = [];
  const rawAnnotations: Omit<RedPenMatch, 'indexNumber'>[] = [];

  // 1. Inspect every URL safely (lexical only)
  const seenUrls = new Set<string>();
  const seenUrlPositions = new Set<number>();

  for (const raw of rawUrls) {
    const cleaned = stripTrailingPunctuation(raw);
    const { anatomy, urlRules, urlAnnotation } = analyzeSingleUrl(cleaned);

    if (!seenUrls.has(cleaned)) {
      seenUrls.add(cleaned);
      urlAnatomyList.push(anatomy);
      for (const r of urlRules) {
        if (!allRules.some((existing) => existing.id === r.id)) {
          allRules.push(r);
        }
      }
    }

    if (urlAnnotation) {
      let searchFrom = 0;
      while (searchFrom < text.length) {
        const idx = text.indexOf(cleaned, searchFrom);
        if (idx === -1) break;
        if (!seenUrlPositions.has(idx)) {
          seenUrlPositions.add(idx);
          rawAnnotations.push({
            ...urlAnnotation,
            id: `${urlAnnotation.id}-${idx}`,
            startIndex: idx,
            endIndex: idx + cleaned.length,
          });
        }
        searchFrom = idx + cleaned.length;
      }
    }
  }

  // 2. Inspect English, Hinglish, and Devanagari message phrases
  for (const rule of PHRASE_RULES) {
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    let addedRuleHit = false;
    while ((match = rule.pattern.exec(text)) !== null) {
      const startIndex = match.index;
      const phrase = match[0];
      const endIndex = startIndex + phrase.length;

      if (!addedRuleHit) {
        allRules.push({
          id: rule.id,
          name: rule.categoryLabel,
          source: 'language',
          severity: rule.severity,
          points: rule.points,
          explanation: rule.whySuspicious,
        });
        addedRuleHit = true;
      }

      rawAnnotations.push({
        id: `${rule.id}-${startIndex}`,
        phrase,
        startIndex,
        endIndex,
        category: rule.category,
        categoryLabel: rule.categoryLabel,
        whySuspicious: rule.whySuspicious,
        potentialImpact: rule.potentialImpact,
        recommendedAction: rule.recommendedAction,
        severity: rule.severity,
      });
    }
  }

  // 3. Resolve overlapping annotations deterministically (earlier start -> high severity -> longer span)
  rawAnnotations.sort((a, b) => {
    if (a.startIndex !== b.startIndex) return a.startIndex - b.startIndex;
    if (a.severity !== b.severity) return a.severity === 'high' ? -1 : 1;
    return b.endIndex - b.startIndex - (a.endIndex - a.startIndex);
  });

  const nonOverlapping: RedPenMatch[] = [];
  let cursor = 0;
  for (const item of rawAnnotations) {
    if (item.startIndex < 0 || item.startIndex < cursor) continue;
    nonOverlapping.push({
      ...item,
      indexNumber: nonOverlapping.length + 1,
    });
    cursor = item.endIndex;
  }

  // 4. Calibrated deterministic scoring & classification
  const riskScore = calculateCalibratedRiskScore(allRules);
  const highSeverityCount = allRules.filter((r) => r.severity === 'high').length;

  let verdict: RiskLevel = 'SAFE';
  if (riskScore >= 58 || highSeverityCount >= 2) {
    verdict = 'DANGEROUS';
  } else if (riskScore >= 18 || allRules.length >= 1) {
    verdict = 'SUSPICIOUS';
  }

  const scamCategory =
    verdict === 'SAFE'
      ? {
          key: 'safe_general',
          label: { en: 'No Strong Risk Indicators', hi: 'कोई बड़ा जोखिम संकेत नहीं' },
        }
      : inferScamCategory(text, urlAnatomyList);

  const summary: LocalizedText =
    verdict === 'DANGEROUS'
      ? {
          en: `High-risk scam indicators detected (${allRules.length} rule signals, ${nonOverlapping.length} red-pen marks). Treat this message as unsafe and do not click or pay.`,
          hi: `अत्यधिक जोखिम वाले स्कैम संकेत मिले हैं (${allRules.length} नियम संकेत, ${nonOverlapping.length} लाल निशान)। इस संदेश पर भरोसा न करें और कोई लिंक न खोलें।`,
        }
      : verdict === 'SUSPICIOUS'
        ? {
            en: `Caution advised: ${allRules.length} suspicious indicator(s) spotted. Verify independently through official channels before acting.`,
            hi: `सावधानी बरतें: ${allRules.length} संदिग्ध संकेत मिले हैं। कोई भी कदम उठाने से पहले आधिकारिक माध्यम से पुष्टि करें।`,
          }
        : {
            en: 'No strong phishing URL or scam language indicators were detected by local rules. Still verify unexpected requests independently—this is not a guarantee of safety.',
            hi: 'स्थानीय नियमों में कोई बड़ा फ़िशिंग लिंक या स्कैम संकेत नहीं मिला। फिर भी किसी अनजान अनुरोध की अलग से पुष्टि करें—यह पूर्ण सुरक्षा की गारंटी नहीं है।',
          };

  const supportingSignals: LocalizedText[] =
    allRules.length > 0
      ? allRules.slice(0, 5).map((r) => r.name)
      : [
          {
            en: 'No known urgency, OTP/PIN, or look-alike domain patterns detected',
            hi: 'कोई ज्ञात जल्दबाजी, OTP/PIN मांग या नकली डोमेन पैटर्न नहीं मिला',
          },
        ];

  const mlStatus = {
    status: 'pending_backend' as const,
    label: { en: 'Pending Phase 4 FastAPI Integration', hi: 'चरण 4 बैकएंड एकीकरण प्रतीक्षित' },
    note: {
      en: 'Frontend-only demonstration mode: ML classifier is not connected yet and no synthetic ML scores are fabricated.',
      hi: 'केवल फ्रंटएंड डेमो मोड: ML मॉडल अभी जुड़ा नहीं है और कोई नकली स्कोर नहीं दिखाया गया है।',
    },
    plannedEndpoint: 'POST /api/v1/analyze (FastAPI + scikit-learn)',
  };

  return {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    input: text,
    inputType,
    sampleLabel: request.sampleId,
    scamCategoryKey: scamCategory.key,
    scamCategory: scamCategory.label,
    verdict,
    severity: computeRiskSeverity({
      verdict,
      riskScore,
      scamCategoryKey: scamCategory.key,
      ruleHits: allRules,
      mlStatus,
      isLocalFallback: false,
    }),
    riskScore,
    summary,
    annotations: nonOverlapping,
    urlAnatomyList,
    ruleHits: allRules,
    supportingSignals,
    mlStatus,
    isDemoRecord,
  };
}

export async function analyzeInput(request: ScanRequest): Promise<ScanResult> {
  return Promise.resolve(analyzeInputSync(request, false));
}
