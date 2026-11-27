import type { Language } from '../types/scan.ts';

export interface EmergencyAnswers {
  linkOpened: boolean;
  credentialsShared: boolean;
  moneyTransferred: boolean;
}

export interface EmergencyActionItem {
  id: string;
  sectionKey: 'money' | 'credentials' | 'link' | 'device' | 'preventive';
  priority: 'critical' | 'high' | 'medium';
  text: string;
}

export interface EmergencyActionSection {
  key: 'money' | 'credentials' | 'link' | 'device' | 'preventive';
  title: string;
  badge: string;
  items: EmergencyActionItem[];
}

export interface EmergencyActionPlan {
  language: Language;
  urgencyLevel: 'critical' | 'high' | 'moderate' | 'preventive';
  headline: string;
  summary: string;
  show1930Call: boolean;
  showPortalLink: boolean;
  sections: EmergencyActionSection[];
  mandatoryWarnings: string[];
}

export const EMERGENCY_QUESTIONS: ReadonlyArray<{
  key: keyof EmergencyAnswers;
  number: number;
  en: string;
  hi: string;
}> = [
  {
    key: 'linkOpened',
    number: 1,
    en: 'Did you open the suspicious link?',
    hi: 'क्या आपने संदिग्ध लिंक खोला?',
  },
  {
    key: 'credentialsShared',
    number: 2,
    en: 'Did you share an OTP, UPI PIN, password, card details, or banking credentials?',
    hi: 'क्या आपने OTP, UPI PIN, पासवर्ड, कार्ड विवरण या बैंकिंग जानकारी साझा की?',
  },
  {
    key: 'moneyTransferred',
    number: 3,
    en: 'Did you transfer money?',
    hi: 'क्या आपने पैसे ट्रांसफर किए?',
  },
];

export function buildEmergencyActionPlan(
  answers: EmergencyAnswers,
  language: Language
): EmergencyActionPlan {
  const isHi = language === 'hi';
  const sections: EmergencyActionSection[] = [];

  if (answers.moneyTransferred) {
    sections.push({
      key: 'money',
      title: isHi
        ? 'C. पैसे ट्रांसफर हो गए हैं — तत्काल वित्तीय धोखाधड़ी कदम'
        : 'C. Money Transferred — Urgent Financial Fraud Actions',
      badge: isHi ? 'तत्काल प्राथमिकता' : 'IMMEDIATE PRIORITY',
      items: [
        {
          id: 'money-contact-bank',
          sectionKey: 'money',
          priority: 'critical',
          text: isHi
            ? 'तुरंत अपने बैंक या भुगतान ऐप सहायता से संपर्क करें—केवल उनके आधिकारिक ऐप, बैंक पासबुक/कार्ड पर छपे नंबर या आधिकारिक वेबसाइट से सत्यापित हेल्पलाइन पर।'
            : 'Contact your bank or payment provider immediately using only an independently verified official helpline, official mobile app, or number printed on your card.',
        },
        {
          id: 'money-call-1930',
          sectionKey: 'money',
          priority: 'critical',
          text: isHi
            ? 'जितनी जल्दी हो सके राष्ट्रीय साइबर वित्तीय धोखाधड़ी हेल्पलाइन 1930 पर कॉल करें।'
            : 'Call the National Cyber Financial Fraud Helpline 1930 as soon as possible.',
        },
        {
          id: 'money-portal',
          sectionKey: 'money',
          priority: 'critical',
          text: isHi
            ? 'आधिकारिक राष्ट्रीय साइबर अपराध रिपोर्टिंग पोर्टल https://cybercrime.gov.in पर तुरंत शिकायत दर्ज करें।'
            : 'Report the incident manually through the official portal https://cybercrime.gov.in.',
        },
        {
          id: 'money-preserve',
          sectionKey: 'money',
          priority: 'high',
          text: isHi
            ? 'सभी UTR / लेनदेन ID, भुगतान रसीद, स्क्रीनशॉट, बैंक SMS/ईमेल सूचनाएँ और सटीक समय सुरक्षित रखें।'
            : 'Preserve the UTR / transaction ID, payment receipts, screenshots, bank notifications, and exact timestamps.',
        },
      ],
    });
  }

  if (answers.credentialsShared) {
    sections.push({
      key: 'credentials',
      title: isHi
        ? 'B. OTP, PIN या बैंकिंग विवरण साझा किया गया — खाता सुरक्षा कदम'
        : 'B. Credentials or OTP Shared — Account Lockdown Actions',
      badge: isHi ? 'उच्च प्राथमिकता' : 'HIGH PRIORITY',
      items: [
        {
          id: 'cred-contact-bank',
          sectionKey: 'credentials',
          priority: 'high',
          text: isHi
            ? 'स्वतंत्र रूप से सत्यापित आधिकारिक नंबर या आधिकारिक बैंक ऐप से बैंक/भुगतान सेवा को सूचित करें (कभी संदिग्ध संदेश में दिए नंबर पर कॉल न करें)।'
            : 'Contact your bank or payment provider using an independently verified official number or official app—never a number given inside a suspicious message.',
        },
        {
          id: 'cred-block-instruments',
          sectionKey: 'credentials',
          priority: 'high',
          text: isHi
            ? 'बैंक से प्रभावित नेटबैंकिंग, UPI, डेबिट/क्रेडिट कार्ड या खाता एक्सेस को उपयुक्त रूप से ब्लॉक या सुरक्षित करने का अनुरोध करें।'
            : 'Ask your bank/provider to block or secure affected cards, UPI access, or banking credentials as appropriate.',
        },
        {
          id: 'cred-change-passwords',
          sectionKey: 'credentials',
          priority: 'high',
          text: isHi
            ? 'किसी दूसरे भरोसेमंद और सुरक्षित डिवाइस से प्रभावित ईमेल, बैंक और भुगतान खातों के पासवर्ड व PIN तुरंत बदलें।'
            : 'Change compromised passwords and banking PINs from a separate trusted device.',
        },
        {
          id: 'cred-no-more-otp',
          sectionKey: 'credentials',
          priority: 'high',
          text: isHi
            ? 'आगे किसी भी कॉलर, लिंक या संदेश के साथ कभी दूसरा OTP या UPI PIN साझा न करें।'
            : 'Never share another OTP or UPI PIN with anyone claiming to "reverse" or "verify" the issue.',
        },
      ],
    });
  }

  if (answers.linkOpened) {
    sections.push({
      key: 'link',
      title: isHi
        ? 'A. संदिग्ध लिंक खोला गया — तुरंत रोकथाम'
        : 'A. Suspicious Link Opened — Containment Steps',
      badge: isHi ? 'सावधानी कदम' : 'CONTAINMENT',
      items: [
        {
          id: 'link-close-page',
          sectionKey: 'link',
          priority: 'high',
          text: isHi
            ? 'तुरंत वह वेब पेज / ब्राउज़र टैब बंद करें।'
            : 'Close the page immediately.',
        },
        {
          id: 'link-no-interact',
          sectionKey: 'link',
          priority: 'medium',
          text: isHi
            ? 'उस पेज पर आगे कोई क्लिक न करें, कोई फ़ॉर्म न भरें और किसी पॉप-अप को अनुमति न दें।'
            : 'Do not interact further, submit forms, or accept permissions on that page.',
        },
        {
          id: 'link-no-download',
          sectionKey: 'link',
          priority: 'high',
          text: isHi
            ? 'वहाँ से कोई भी फ़ाइल या ऐप (.apk आदि) डाउनलोड या इंस्टॉल न करें।'
            : 'Do not download or install any files.',
        },
        {
          id: 'link-do-not-open-download',
          sectionKey: 'link',
          priority: 'high',
          text: isHi
            ? 'यदि कुछ अनजाने में डाउनलोड हो गया है, तो उसे बिल्कुल न खोलें और तुरंत हटा दें।'
            : 'If anything was downloaded, do not open or install it.',
        },
        {
          id: 'link-check-device-guidance',
          sectionKey: 'link',
          priority: 'medium',
          text: isHi
            ? 'यदि कोई संदिग्ध ऐप/APK इंस्टॉल हो गया हो, तो नीचे दिए गए "संदिग्ध APK / ऐप इंस्टॉल होने पर" सुरक्षा निर्देशों का पालन करें।'
            : 'If suspicious software or an APK was installed, follow the compromised-device guidance below.',
        },
      ],
    });

    sections.push({
      key: 'device',
      title: isHi
        ? 'D. यदि कोई संदिग्ध APK / ऐप इंस्टॉल हो गया हो (डिवाइस सुरक्षा)'
        : 'D. If a Suspicious APK / App Was Installed',
      badge: isHi ? 'डिवाइस सुरक्षा' : 'DEVICE SAFETY',
      items: [
        {
          id: 'dev-stop-banking',
          sectionKey: 'device',
          priority: 'high',
          text: isHi
            ? 'जब तक डिवाइस की पूरी जाँच न हो जाए, तब तक उस फ़ोन/डिवाइस से बैंकिंग या UPI लेनदेन न करें।'
            : 'Do not use that device for banking, UPI, or financial apps until it has been checked.',
        },
        {
          id: 'dev-no-otp-passwords',
          sectionKey: 'device',
          priority: 'high',
          text: isHi
            ? 'उस डिवाइस पर कोई भी नया पासवर्ड, पिन या OTP दर्ज करने से बचें।'
            : 'Avoid entering passwords, PINs, or OTPs on that device.',
        },
        {
          id: 'dev-trusted-help',
          sectionKey: 'device',
          priority: 'medium',
          text: isHi
            ? 'किसी भरोसेमंद तकनीकी व्यक्ति या आधिकारिक डिवाइस सहायता केंद्र से फोन जांच व रीसेट की मदद लें।'
            : 'Seek trusted technical or authorized device-support assistance to inspect or clean the device.',
        },
        {
          id: 'dev-no-random-cleaner',
          sectionKey: 'device',
          priority: 'medium',
          text: isHi
            ? 'अनजान वेबसाइट या संदेश से सुझाया गया कोई दूसरा अनजान "एंटीवायरस/क्लीनर" ऐप इंस्टॉल न करें।'
            : 'Do not install another random third-party "security" or "cleaner" app recommended via SMS/popups.',
        },
      ],
    });
  }

  if (!answers.linkOpened && !answers.credentialsShared && !answers.moneyTransferred) {
    sections.push({
      key: 'preventive',
      title: isHi
        ? 'सुरक्षित स्थिति — कोई लिंक नहीं खोला गया और कोई जानकारी/पैसा नहीं गया'
        : 'Preventive Steps — No Link Opened, No Credentials or Money Shared',
      badge: isHi ? 'रोकथाम' : 'PREVENTIVE',
      items: [
        {
          id: 'prev-ignore-block',
          sectionKey: 'preventive',
          priority: 'medium',
          text: isHi
            ? 'संदेश के लिंक को न खोलें और संदेश के अंदर दिए किसी भी अनजान नंबर पर कॉल न करें।'
            : 'Keep the link closed, ignore threats, and never call phone numbers supplied inside suspicious messages.',
        },
        {
          id: 'prev-chakshu',
          sectionKey: 'preventive',
          priority: 'medium',
          text: isHi
            ? 'बिना पैसे कटे संदिग्ध कॉल/SMS की रिपोर्ट दूरसंचार विभाग के संचार साथी (चक्षु) पोर्टल या आधिकारिक हेल्पलाइन पर करें।'
            : 'You can report fraud SMS/calls proactively on Sanchar Saathi Chakshu (https://sancharsaathi.gov.in).',
        },
      ],
    });
  }

  const urgencyLevel: EmergencyActionPlan['urgencyLevel'] = answers.moneyTransferred
    ? 'critical'
    : answers.credentialsShared
      ? 'high'
      : answers.linkOpened
        ? 'moderate'
        : 'preventive';

  const headline =
    urgencyLevel === 'critical'
      ? isHi
        ? 'तत्काल वित्तीय धोखाधड़ी कार्यवाही आवश्यक'
        : 'Immediate Financial Fraud Response Needed'
      : urgencyLevel === 'high'
        ? isHi
          ? 'खाता सुरक्षा कार्यवाही: बैंक से संपर्क करें और पासवर्ड बदलें'
          : 'Account Security Response: Contact Bank & Secure Credentials'
        : urgencyLevel === 'moderate'
          ? isHi
            ? 'लिंक रोकथाम: पेज बंद करें और डिवाइस सुरक्षित रखें'
            : 'Containment Checklist: Close Page & Protect Device'
          : isHi
            ? 'बचाव मार्गदर्शन: सतर्क रहें और प्रेषक को ब्लॉक करें'
            : 'Preventive Guidance: Stay Cautious & Report Sender';

  const summary =
    urgencyLevel === 'critical'
      ? isHi
        ? 'तुरंत अपने आधिकारिक बैंक माध्यम, 1930 और https://cybercrime.gov.in पर रिपोर्ट करें। नीचे दिए चरण पूरे होने पर टिक करें।'
        : 'Act promptly by contacting your official bank channel, calling 1930, and reporting via https://cybercrime.gov.in. Tick completed items as you go.'
      : urgencyLevel === 'high'
        ? isHi
          ? 'सत्यापित आधिकारिक माध्यम से अपना खाता व कार्ड सुरक्षित करें और नीचे दिए कदम पूरे करें।'
          : 'Secure compromised accounts through independently verified official bank channels immediately.'
        : isHi
          ? 'अपने उत्तरों के आधार पर नीचे दिए गए कदमों की समीक्षा करें।'
          : 'Review the tailored containment and safety steps below based on your answers.';

  const mandatoryWarnings = isHi
    ? [
        'UPI PIN चेतावनी: UPI PIN केवल खाते से पैसे भेजने (भुगतान) के लिए होता है—पैसे या रिफंड पाने के लिए कभी PIN या OTP न डालें।',
        'आधिकारिक नंबर नियम: कभी भी संदिग्ध संदेश या चैट में दिए फ़ोन नंबर पर कॉल न करें; हमेशा बैंक कार्ड के पीछे या आधिकारिक वेबसाइट से नंबर जाँचें।',
        'स्वचालित कॉल/रिपोर्ट नहीं: SCAM KAVACH अपने-आप कॉल या पुलिस/बैंक रिपोर्ट नहीं भेजता; कृपया नीचे दिए बटन से स्वयं कॉल या पोर्टल उपयोग करें।',
        'राशि वापसी की गारंटी नहीं: समय पर रिपोर्ट करने से संदिग्ध राशि फ्रीज़ होने की संभावना बढ़ती है, लेकिन पैसे वापस मिलने की गारंटी नहीं होती।',
      ]
    : [
        'UPI PIN Warning: A UPI PIN ONLY authorizes outgoing payments from your account—never enter your UPI PIN or share an OTP to receive money or refunds.',
        'Never Call Numbers From Suspicious Messages: Always verify helpline numbers independently from your bank card, passbook, or official mobile app.',
        'No Automatic Reporting: SCAM KAVACH never places calls or files complaints automatically—clicking 1930 or cybercrime.gov.in lets you act manually.',
        'No Recovery Guarantee: Prompt reporting improves the chance of freezing suspicious transfers, though recovery of transferred funds cannot be guaranteed.',
      ];

  return {
    language,
    urgencyLevel,
    headline,
    summary,
    show1930Call: answers.moneyTransferred,
    showPortalLink: answers.moneyTransferred || answers.credentialsShared,
    sections,
    mandatoryWarnings,
  };
}
