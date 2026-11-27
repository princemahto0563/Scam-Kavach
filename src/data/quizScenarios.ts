import type { Language, LocalizedText } from '../types/scan.ts';

export interface QuizOption {
  id: string;
  label: LocalizedText;
  isCorrect: boolean;
  explanation: LocalizedText;
}

export interface QuizScenario {
  id: string;
  scenarioNumber: number;
  categoryTitle: LocalizedText;
  senderType: LocalizedText;
  sampleMessage: LocalizedText;
  questionPrompt: LocalizedText;
  options: QuizOption[];
  safetyTakeaway: LocalizedText;
}

export const spotTheScamScenarios: QuizScenario[] = [
  {
    id: 'quiz-india-post',
    scenarioNumber: 1,
    categoryTitle: {
      en: 'Scenario 1: Fake India Post Delivery SMS',
      hi: 'परिदृश्य 1: नकली इंडिया पोस्ट डिलीवरी SMS',
    },
    senderType: {
      en: 'Synthetic SMS Preview · Non-Clickable Example',
      hi: 'सिंथेटिक SMS उदाहरण · गैर-क्लिक करने योग्य',
    },
    sampleMessage: {
      en: 'India Post Notice: Your parcel IN-482910 is held due to an incomplete address. Pay Rs. 25 redelivery fee within 12 hours at indiapost-fee-demo.invalid/pay or the parcel will be returned.',
      hi: 'इंडिया पोस्ट सूचना: गलत पते के कारण आपका पार्सल IN-482910 रोक दिया गया है। 12 घंटे के भीतर indiapost-fee-demo.invalid/pay पर ₹25 रिडिलीवरी शुल्क जमा करें, अन्यथा पार्सल वापस भेज दिया जाएगा।',
    },
    questionPrompt: {
      en: 'Which detail confirms this is a delivery scam rather than an authentic India Post alert?',
      hi: 'कौन सा संकेत साबित करता है कि यह असली इंडिया पोस्ट संदेश नहीं बल्कि एक स्कैम है?',
    },
    options: [
      {
        id: 'opt-a',
        label: {
          en: 'A small Rs. 25 fee is cheap, so paying it quickly via the SMS link avoids losing the parcel.',
          hi: '₹25 का शुल्क बहुत कम है, इसलिए पार्सल बचाने के लिए लिंक से तुरंत भुगतान कर देना चाहिए।',
        },
        isCorrect: false,
        explanation: {
          en: 'Unsafe choice: Fraudsters intentionally ask for small Rs. 25–50 amounts so victims lower their guard and enter debit card details, CVV, and OTP on the fake payment page.',
          hi: 'असुरक्षित विकल्प: ठग जानबूझकर ₹25–₹50 जैसी छोटी राशि मांगते हैं ताकि आप बिना शक किए अपने कार्ड नंबर, CVV और OTP नकली पेज पर दर्ज कर दें।',
        },
      },
      {
        id: 'opt-b',
        label: {
          en: 'The domain is not official indiapost.gov.in, and India Post never charges urgent online re-delivery fees via SMS links.',
          hi: 'लिंक आधिकारिक indiapost.gov.in नहीं है, और इंडिया पोस्ट SMS लिंक से कभी तुरंत रिडिलीवरी शुल्क नहीं मांगता।',
        },
        isCorrect: true,
        explanation: {
          en: 'Correct! Official Indian government portals end in .gov.in (such as indiapost.gov.in). Real parcel tracking never demands emergency Rs. 25 fees through third-party links.',
          hi: 'सही उत्तर! भारत सरकार के आधिकारिक पोर्टल .gov.in (जैसे indiapost.gov.in) पर होते हैं। असली कूरियर सेवाएं ऐसे अनजान लिंक पर कभी ₹25 रिडिलीवरी शुल्क नहीं मांगतीं।',
        },
      },
      {
        id: 'opt-c',
        label: {
          en: 'Because it includes a tracking code (IN-482910), the parcel must already be in your name.',
          hi: 'क्योंकि इसमें ट्रैकिंग नंबर (IN-482910) लिखा है, इसलिए यह पार्सल अवश्य आपका ही होगा।',
        },
        isCorrect: false,
        explanation: {
          en: 'Misleading assumption: Scammers put random or fake tracking codes in bulk SMS blasts to make templates look official. Always verify your consignment number directly on indiapost.gov.in.',
          hi: 'भ्रामक धारणा: ठग संदेश को असली दिखाने के लिए कोई भी नकली ट्रैकिंग नंबर लिख देते हैं। हमेशा सीधे indiapost.gov.in पर जाकर नंबर जांचें।',
        },
      },
    ],
    safetyTakeaway: {
      en: 'Check courier tracking numbers directly on the official website where you placed the order—never through urgent fee links.',
      hi: 'पार्सल की स्थिति हमेशा सीधे आधिकारिक वेबसाइट या ऐप पर जांचें—शुल्क वाले किसी भी SMS लिंक पर नहीं।',
    },
  },
  {
    id: 'quiz-apk-trap',
    scenarioNumber: 2,
    categoryTitle: {
      en: 'Scenario 2: WhatsApp APK Installation Trap',
      hi: 'परिदृश्य 2: व्हाट्सऐप पर नकली APK ऐप का जाल',
    },
    senderType: {
      en: 'Synthetic WhatsApp Message · File Install Lure',
      hi: 'सिंथेटिक व्हाट्सऐप संदेश · नकली ऐप फ़ाइल जाल',
    },
    sampleMessage: {
      en: 'RBI Bonus Update: Your bank KYC points are ready! Install the attached BankBonus-Verify.apk file inside WhatsApp to credit Rs. 5,000 directly into your account today.',
      hi: 'RBI बोनस अपडेट: आपका बैंक KYC इनाम तैयार है! आज ही खाते में ₹5,000 पाने के लिए व्हाट्सऐप में भेजी गई BankBonus-Verify.apk फ़ाइल तुरंत इंस्टॉल करें।',
    },
    questionPrompt: {
      en: 'What is the biggest danger in installing an .apk file received on WhatsApp?',
      hi: 'व्हाट्सऐप पर मिली किसी .apk फ़ाइल को फोन में इंस्टॉल करने का सबसे बड़ा खतरा क्या है?',
    },
    options: [
      {
        id: 'opt-a',
        label: {
          en: 'It is safe if the file icon uses a bank or RBI logo and asks for SMS permission once.',
          hi: 'यदि ऐप आइकन पर बैंक या RBI का लोगो है और वह केवल SMS अनुमति मांगता है, तो वह सुरक्षित है।',
        },
        isCorrect: false,
        explanation: {
          en: 'Extremely dangerous: Malicious APKs copy official bank logos and specifically request SMS/Notification permissions so they can silently forward your banking OTPs to scammers.',
          hi: 'बेहद खतरनाक: नकली APK ऐप्स असली बैंक का लोगो लगाकर SMS और नोटिफिकेशन की अनुमति मांगते हैं ताकि वे चुपचाप आपके बैंकिंग OTP ठगों तक भेज सकें।',
        },
      },
      {
        id: 'opt-b',
        label: {
          en: 'Opening it briefly without logging in cannot harm your phone.',
          hi: 'बिना लॉगिन किए ऐप को केवल खोलकर देखने से कोई नुकसान नहीं होता।',
        },
        isCorrect: false,
        explanation: {
          en: 'Unsafe myth: Once sideloaded and opened, spyware/trojan APKs run background services immediately, even before you enter any password.',
          hi: 'गलत धारणा: एक बार इंस्टॉल कर खोलने के बाद मैलवेयर ऐप बैकग्राउंड में चलने लगता है, चाहे आप उसमें लॉगिन करें या न करें।',
        },
      },
      {
        id: 'opt-c',
        label: {
          en: 'Official banks and RBI never distribute apps as WhatsApp .apk files—sideloaded APKs can steal OTPs and banking access.',
          hi: 'असली बैंक या RBI कभी व्हाट्सऐप पर .apk फ़ाइल नहीं भेजते—बाहरी APK ऐप्स OTP और बैंक एक्सेस चुरा सकते हैं।',
        },
        isCorrect: true,
        explanation: {
          en: 'Correct! Install banking or government apps only from official stores (Google Play Store / Apple App Store) verified by the official developer. Delete suspicious .apk files immediately.',
          hi: 'सही उत्तर! बैंक या सरकारी ऐप हमेशा केवल Google Play Store या Apple App Store से ही डाउनलोड करें। व्हाट्सऐप पर आई .apk फ़ाइल तुरंत डिलीट करें।',
        },
      },
    ],
    safetyTakeaway: {
      en: 'Never install .apk files shared over WhatsApp, Telegram, or SMS links, and keep "Install unknown apps" turned off.',
      hi: 'व्हाट्सऐप, टेलीग्राम या SMS से भेजी गई कोई भी .apk फ़ाइल कभी इंस्टॉल न करें।',
    },
  },
  {
    id: 'quiz-electricity-sms',
    scenarioNumber: 3,
    categoryTitle: {
      en: 'Scenario 3: Electricity Disconnection SMS Threat',
      hi: 'परिदृश्य 3: बिजली कनेक्शन कटने की धमकी वाला SMS',
    },
    senderType: {
      en: 'Synthetic SMS Preview · Artificial Panic Trap',
      hi: 'सिंथेटिक SMS उदाहरण · कृत्रिम डर का जाल',
    },
    sampleMessage: {
      en: 'ALERT: Your electricity power will be disconnected tonight at 9:30 PM because last month bill did not update. Immediately contact electricity officer on personal mobile +91-90000-XXXXX.',
      hi: 'चेतावनी: पिछले महीने का बिल अपडेट न होने से आज रात 9:30 बजे आपकी बिजली काट दी जाएगी। तुरंत हमारे अधिकारी के निजी मोबाइल नंबर +91-90000-XXXXX पर कॉल करें।',
    },
    questionPrompt: {
      en: 'What is the safest step to take when you get a late-night electricity cutoff threat with a personal mobile number?',
      hi: 'रात में बिजली कटने की धमकी और निजी मोबाइल नंबर वाले ऐसे SMS मिलने पर सबसे सुरक्षित कदम क्या है?',
    },
    options: [
      {
        id: 'opt-a',
        label: {
          en: 'Do not call the personal number; check bill status directly inside your official state electricity app or bill portal.',
          hi: 'SMS वाले निजी नंबर पर कॉल न करें; अपने राज्य के आधिकारिक बिजली बोर्ड ऐप या पोर्टल पर बिल स्थिति जांचें।',
        },
        isCorrect: true,
        explanation: {
          en: 'Correct! Electricity boards do not ask consumers to call a random 10-digit personal mobile number at night. Calling that number leads scammers to push remote-access apps or fake UPI payments.',
          hi: 'सही उत्तर! कोई भी बिजली विभाग रात में निजी 10-अंकीय मोबाइल नंबर पर कॉल करने को नहीं कहता। ऐसे नंबर पर कॉल करने से ठग स्क्रीन-शेयरिंग ऐप या नकली भुगतान करवाते हैं।',
        },
      },
      {
        id: 'opt-b',
        label: {
          en: 'Call the mobile number quickly and install any quick-support app they suggest to verify your bill.',
          hi: 'तुरंत उस मोबाइल नंबर पर कॉल करें और बिल जांच के लिए वे जो सपोर्ट ऐप कहें वह डाउनलोड कर लें।',
        },
        isCorrect: false,
        explanation: {
          en: 'Unsafe choice: Fraudsters posing as electricity staff ask victims to install screen-sharing apps (AnyDesk/TeamViewer) or transfer small verification amounts to steal control of banking apps.',
          hi: 'असुरक्षित विकल्प: ठग बिल सत्यापन के बहाने स्क्रीन-शेयरिंग ऐप डलवाते हैं या सत्यापन शुल्क के नाम पर आपका बैंक खाता खाली कर देते हैं।',
        },
      },
      {
        id: 'opt-c',
        label: {
          en: 'Forward your consumer ID and debit card screenshot to the WhatsApp number connected to that alert.',
          hi: 'संदेश वाले व्हाट्सऐप नंबर पर अपना कस्टमर नंबर और डेबिट कार्ड की फ़ोटो भेज दें।',
        },
        isCorrect: false,
        explanation: {
          en: 'Unsafe choice: Sharing card images or personal payment credentials over WhatsApp exposes you directly to unauthorized debit transactions.',
          hi: 'असुरक्षित विकल्प: व्हाट्सऐप पर कार्ड की फ़ोटो या बैंकिंग जानकारी साझा करने से तुरंत अनधिकृत भुगतान का खतरा रहता है।',
        },
      },
    ],
    safetyTakeaway: {
      en: 'Night-time cutoff threats asking you to call personal mobile numbers are classic panic scams. Report fraud SMS on Sanchar Saathi Chakshu.',
      hi: 'रात में बिजली कटने और निजी नंबर पर कॉल करने वाले SMS आम ठगी के तरीके हैं। ऐसे संदेश संचार साथी चक्षु पर रिपोर्ट करें।',
    },
  },
];

export const QUIZ_FINAL_TIPS: { en: string[]; hi: string[] } = {
  en: [
    'Pause on impossible deadlines ("today tonight", "within 2 hours")—panic helps scammers rush past common sense.',
    'Check domain endings (.gov.in / official app) instead of brand words inside links, and never install WhatsApp .apk files.',
    'Use National Helpline 1930 immediately if money is debited, and report suspect calls/SMS proactively on Sanchar Saathi Chakshu.',
  ],
  hi: [
    '"आज रात" या "2 घंटे में बंद" जैसी कृत्रिम जल्दबाजी पर रुकें—ठग घबराहट पैदा कर गलती करवाते हैं।',
    'लिंक में सिर्फ कंपनी के नाम के बजाय असली डोमेन (.gov.in / आधिकारिक ऐप) देखें और व्हाट्सऐप पर आई .apk फ़ाइल कभी इंस्टॉल न करें।',
    'पैसे कटने पर तुरंत 1930 पर कॉल करें और संदिग्ध कॉल/SMS की शिकायत संचार साथी चक्षु पर करें।',
  ],
};

export function scoreQuizAnswers(
  answersByScenarioId: Record<string, string>,
  scenarios: QuizScenario[] = spotTheScamScenarios
): { correctCount: number; totalCount: number } {
  let correctCount = 0;
  for (const scenario of scenarios) {
    const chosenId = answersByScenarioId[scenario.id];
    const matched = scenario.options.find((o) => o.id === chosenId);
    if (matched?.isCorrect) {
      correctCount += 1;
    }
  }
  return { correctCount, totalCount: scenarios.length };
}

export function getQuizSummaryText(correctCount: number, totalCount: number, lang: Language): string {
  if (correctCount === totalCount) {
    return lang === 'hi'
      ? `शाबाश! आपने सभी ${totalCount} स्कैम संकेतों को सही पहचाना। परिवार के सदस्यों के साथ भी ये तीन नियम साझा करें।`
      : `Well done! You spotted all ${totalCount} scam signals cleanly. Share these practical checks with parents and family members.`;
  }
  if (correctCount >= Math.ceil(totalCount / 2)) {
    return lang === 'hi'
      ? `अच्छा प्रयास (${correctCount}/${totalCount})। नीचे दिए गए प्रमुख संकेतों को दोहराएँ ताकि अगली बार हर जाल तुरंत पकड़ा जा सके।`
      : `Good effort (${correctCount}/${totalCount}). Review the safety takeaways below so subtle red flags stand out immediately next time.`;
  }
  return lang === 'hi'
    ? `कोई बात नहीं (${correctCount}/${totalCount})—अभ्यास से ही सतर्कता आती है। नीचे दिए गए सरल बचाव नियम पढ़ें और फिर से प्रयास करें।`
    : `Great start (${correctCount}/${totalCount})—spotting scams gets easier with practice. Review the clear takeaways below and try again anytime.`;
}
