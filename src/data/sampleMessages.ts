import type { SampleMessage } from '../types/scan';

export const sampleMessages: SampleMessage[] = [
  {
    id: 'sbi-kyc',
    chipLabel: { en: 'SBI KYC', hi: 'SBI केवाईसी' },
    senderLabel: { en: 'Synthetic SMS · Bank KYC Trap', hi: 'सिंथेटिक एसएमएस · बैंक केवाईसी जाल' },
    categoryKey: 'fake_kyc',
    text: 'Dear SBI Customer, your YONO account will be blocked in 2 hours due to expired PAN KYC. Update immediately at http://sbi-kyc-verify-now.xyz/yono/login and verify OTP to avoid suspension.',
  },
  {
    id: 'parcel-held',
    chipLabel: { en: 'Parcel Held', hi: 'पार्सल रुका' },
    senderLabel: { en: 'Synthetic SMS · Courier Fee Trap', hi: 'सिंथेटिक एसएमएस · कूरियर शुल्क जाल' },
    categoryKey: 'courier_scam',
    text: 'India Post Notice: Your parcel IN-482910 is held at customs due to incomplete address. Pay Rs. 25 redelivery fee within 24 hours at https://indiapost-parcel-fee.top/track?id=482910 or item will be returned.',
  },
  {
    id: 'job-offer',
    chipLabel: { en: 'Job Offer', hi: 'नौकरी ऑफर' },
    senderLabel: { en: 'Synthetic WhatsApp · Work-From-Home Trap', hi: 'सिंथेटिक व्हाट्सऐप · फर्जी नौकरी जाल' },
    categoryKey: 'job_offer',
    text: 'Congratulations! You are shortlisted for Amazon/TCS part-time WFH job. Earn Rs. 4,500 daily for simple mobile ratings. Pay Rs. 999 refundable registration fee at http://hr-careers-onboarding.icu/apply-now to start today.',
  },
  {
    id: 'lottery',
    chipLabel: { en: 'Lottery', hi: 'लॉटरी इनाम' },
    senderLabel: { en: 'Synthetic WhatsApp · Prize Claim Trap', hi: 'सिंथेटिक व्हाट्सऐप · लॉटरी इनाम जाल' },
    categoryKey: 'lottery_scam',
    text: 'MEGA JACKPOT ALERT! Your mobile number won Rs. 25,00,000 in KBC Lucky Draw 2026! Claim prize money before 6 PM by sending processing fee and Aadhaar at https://kbc-winner-claim2026.xyz/reward?code=WIN99',
  },
  {
    id: 'upi-refund',
    chipLabel: { en: 'UPI Refund', hi: 'UPI रिफंड' },
    senderLabel: { en: 'Synthetic SMS · UPI Collect / PIN Trap', hi: 'सिंथेटिक एसएमएस · UPI पिन जाल' },
    categoryKey: 'upi_fraud',
    text: 'Cashback Alert: Your failed electricity bill refund of Rs. 2,450 is approved. Approve the UPI collect request and enter your UPI PIN at https://npci-upi-cashback.top/refund-claim to receive money into your account.',
  },
];
