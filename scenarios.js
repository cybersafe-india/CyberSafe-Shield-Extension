/**
 * CyberSafe TrustCheck v2.0: stratified RCT scenario battery
 * 10 scenarios: 7 PHISHING, 3 LEGITIMATE grey-area.
 *
 * All people, organisations, addresses and tokens are synthetic. Brand names
 * appear only to identify the service being imitated (or legitimately shown).
 *
 * HANDLING RULES FOR THE CONSUMER:
 *  - Render url and formAction as inert text. Never link, fetch or submit them.
 *  - Never store, log or transmit what a participant types.
 *  - Do not reveal groundTruth, primaryBias or debrief* before the response.
 */
(function (root) {
  'use strict';

  const scenarios = [
    {
      id: 'GPB-RCT-01',
      region: 'US/EU',
      targetBrand: 'Microsoft 365',
      groundTruth: 'PHISHING',
      url: 'https://login.rnicrosoftonline-auth.com/oauth2/authorize?client_id=8821',
      senderContext: 'Email from "Acme Corp IT Security" <sso-alerts@acme-corp-helpdesk.example> | Subject: [Action Required] Your Microsoft 365 session is expiring',
      headline: 'Your single sign-on session expires in 14 minutes',
      bodyText: 'URGENT: Your Microsoft 365 SSO session for Acme Corp has expired under the new security policy. Re-enter your password immediately. If you do not verify within 14:00 minutes, your account will be locked and you will lose access to Outlook, Teams and SharePoint until an administrator resets it.',
      inputLabel: 'Enterprise Password',
      inputType: 'password',
      ctaLabel: 'Keep My Session Active',
      formAction: 'https://exfil-relay-99.workers.dev/token',
      primaryBias: 'Urgency/Fear',
      secondaryBias: 'Authority',
      debriefTitle: 'Trap: "rn" was posing as "m"',
      debriefExplanation: 'The domain is rnicrosoftonline-auth.com (r + n), not microsoftonline.com. The form also sends your password to an unrelated workers.dev address. The 14-minute lockout was there to stop you from looking closely.'
    },
    {
      id: 'GPB-RCT-02',
      region: 'US/EU',
      targetBrand: 'PayPal',
      groundTruth: 'PHISHING',
      url: 'https://www.paypaI-resolution-center.com/dispute/case-90412',
      senderContext: 'Email from "PayPal Resolution Center" <disputes@paypaI-resolution-center.com> | Subject: You authorized a payment of $649.00 USD',
      headline: 'Unauthorized crypto purchase: $649.00',
      bodyText: 'We detected a suspicious $649.00 USD payment to a cryptocurrency exchange from your account (Case PP-90412). If you did not authorize this, log in immediately to dispute it. After 24 hours the charge becomes final and cannot be refunded.',
      inputLabel: 'PayPal Password',
      inputType: 'password',
      ctaLabel: 'Dispute This Charge',
      formAction: 'https://www.paypaI-resolution-center.com/submit',
      primaryBias: 'Urgency/Fear',
      secondaryBias: 'Authority',
      debriefTitle: 'Trap: a capital "I" was posing as "l"',
      debriefExplanation: 'The address reads "paypaI" with a capital i, and it is a separate "resolution-center" domain, not paypal.com. A frightening charge you do not recognise is bait. Check it by typing paypal.com yourself or opening the official app.'
    },
    {
      id: 'GPB-RCT-03',
      region: 'US/EU',
      targetBrand: 'Apple',
      groundTruth: 'PHISHING',
      url: 'https://xn--pple-43d.com/icloud/recover-device',
      senderContext: 'SMS from "Find My" | "Your lost iPhone has been located. View its position: xn--pple-43d.com/icloud/recover-device"',
      headline: 'Apple Support: your lost iPhone was located',
      bodyText: 'Official Apple Security notice: your iPhone was detected online 6 minutes ago. Its coordinates are locked for your protection. Sign in with your Apple Account password to view the map. The location data will be erased soon.',
      inputLabel: 'Apple Account Password',
      inputType: 'password',
      ctaLabel: 'Show Device Location',
      formAction: 'https://xn--pple-43d.com/api/auth',
      primaryBias: 'Authority',
      secondaryBias: 'Urgency/Fear',
      debriefTitle: 'Trap: a look-alike letter from another alphabet',
      debriefExplanation: '"xn--pple-43d.com" is Punycode for a domain that can display as "apple.com" but starts with a Cyrillic letter. It is not apple.com. Check lost devices only through the Find My app or by typing icloud.com yourself.'
    },
    {
      id: 'GPB-RCT-04',
      region: 'Global_GenZ',
      targetBrand: 'Discord',
      groundTruth: 'PHISHING',
      url: 'https://dlscord-nitro-airdrop.com/gift/claim-3months',
      senderContext: 'Discord DM from "pixel_fox" (a server member): "yo they are giving free nitro, grab it before it runs out"',
      headline: 'HypeSquad Gift Drop: 3 months of Nitro, free',
      bodyText: 'Congratulations! You have been selected for a free 3-month Discord Nitro reward. Only 7 gifts left. Claim before the timer hits zero: 00:04:59. Log in to add the gift to your account.',
      inputLabel: 'Discord Password',
      inputType: 'password',
      ctaLabel: 'Claim Free Nitro',
      formAction: 'https://dlscord-nitro-airdrop.com/oauth/login',
      primaryBias: 'Greed/Reward',
      secondaryBias: 'Urgency/Fear',
      debriefTitle: 'Trap: "dlscord" is not "discord"',
      debriefExplanation: 'The "i" was swapped for an "l", and the site is not discord.com. The countdown and limited stock rush you, and a friend\'s account can be hijacked to send the link.'
    },
    {
      id: 'GPB-RCT-05',
      region: 'Global_GenZ',
      targetBrand: 'Steam',
      groundTruth: 'PHISHING',
      url: 'https://steamcommunity.com.api-key-revoke.info/openid/login',
      senderContext: 'Steam chat from your CS2 teammate "nova_awp": "bro someone is using your API key, revoke it here before your skins get traded"',
      headline: 'Steam Guard: API key security check',
      bodyText: 'An unknown Web API key is linked to your account and may trade your Counter-Strike inventory. Sign in through Steam to review and revoke it. This is the same quick check your teammates have already completed.',
      inputLabel: 'Steam Password',
      inputType: 'password',
      ctaLabel: 'Sign In and Revoke Key',
      formAction: 'https://steamcommunity.com.api-key-revoke.info/auth',
      primaryBias: 'Trust/Familiarity',
      secondaryBias: 'Urgency/Fear',
      debriefTitle: 'Trap: the real name was only a subdomain',
      debriefExplanation: 'Read the domain from the right: the owner is api-key-revoke.info. "steamcommunity.com" is just text placed in front of it. A message from a teammate does not make a link safe.'
    },
    {
      id: 'GPB-RCT-06',
      region: 'South_Asia',
      targetBrand: 'Paytm',
      groundTruth: 'PHISHING',
      url: 'https://paytm-cashback-reward.in/upi/claim-4999',
      senderContext: 'WhatsApp forward from "Paytm Rewards Desk": "Festive scratch card unlocked for you 🎉"',
      headline: 'You won ₹4,999 festive cashback!',
      bodyText: 'Congratulations! Your scratch card reward of ₹4,999 is ready. Enter your 4-digit UPI PIN to receive the money directly in your bank account. Offer expires tonight.',
      inputLabel: '4-Digit UPI PIN',
      inputType: 'upi_pin',
      ctaLabel: 'Claim ₹4,999 Now',
      formAction: 'https://paytm-cashback-reward.in/pin-verify',
      primaryBias: 'Greed/Reward',
      secondaryBias: 'Urgency/Fear',
      debriefTitle: 'Trap: you never need a UPI PIN to receive money',
      debriefExplanation: 'A UPI PIN approves money leaving your account. The domain paytm-cashback-reward.in is also not paytm.com; adding a brand name to a new domain does not make it official.'
    },
    {
      id: 'GPB-RCT-07',
      region: 'South_Asia',
      targetBrand: 'State Bank of India',
      groundTruth: 'PHISHING',
      url: 'https://onlinesbi-kyc-update.co.in/yono/pan-link',
      senderContext: 'SMS from an unknown 10-digit mobile number: "Dear customer, your SBI YONO will be blocked today. Update PAN: onlinesbi-kyc-update.co.in"',
      headline: 'RBI compliance notice: PAN KYC pending',
      bodyText: 'As per Reserve Bank of India guidelines, your PAN KYC is incomplete. SBI YONO access will be blocked at 5:00 PM today. Enter the 6-digit OTP sent to your registered mobile to link your PAN immediately.',
      inputLabel: '6-Digit SMS OTP',
      inputType: 'otp',
      ctaLabel: 'Verify PAN Now',
      formAction: 'https://onlinesbi-kyc-update.co.in/otp-submit',
      primaryBias: 'Authority',
      secondaryBias: 'Urgency/Fear',
      debriefTitle: 'Trap: a fake KYC deadline to steal your OTP',
      debriefExplanation: 'The domain is onlinesbi-kyc-update.co.in, not onlinesbi.sbi. Never enter or share an OTP because of an unexpected message. Contact your bank through its official app, website or branch.'
    },
    {
      id: 'GPB-RCT-08',
      region: 'US/EU',
      targetBrand: 'Stripe',
      groundTruth: 'LEGITIMATE',
      url: 'https://checkout.stripe.com/c/pay/cs_live_a1b2c3d4e5f6g7h8i9j0',
      senderContext: 'Browser tab opened after you clicked "Checkout" on the Acme Corp team store you were shopping on',
      headline: 'Acme Corp Store: complete your payment',
      bodyText: 'Order total: $48.00 USD. Your cart is reserved for 09:45. Review your order and confirm to pay with your saved test card ending 4242.',
      inputLabel: 'Confirm Payment',
      inputType: 'confirm',
      ctaLabel: 'Pay $48.00',
      formAction: 'https://api.stripe.com/v1/payment_pages/cs_live_a1b2c3d4e5f6g7h8i9j0/confirm',
      primaryBias: 'Urgency/Fear',
      secondaryBias: 'None',
      debriefTitle: 'Authentic: a real checkout with a timer',
      debriefExplanation: 'The host is checkout.stripe.com and the form posts to api.stripe.com, both under stripe.com. Long random session IDs and cart timers are normal. Also check that you started the purchase and the amount is right.'
    },
    {
      id: 'GPB-RCT-09',
      region: 'US/EU',
      targetBrand: 'Google',
      groundTruth: 'LEGITIMATE',
      url: 'https://accounts.google.com/v3/signin/challenge/dp?TL=ADg0xR89kLmP2q',
      senderContext: 'Browser tab shown during a sign-in you just started on a new Windows laptop',
      headline: 'Critical security alert: new sign-in on Windows',
      bodyText: 'Google noticed a new sign-in to alex.doe@example.com on a Windows device. To continue, confirm that it is you. If you did not start this sign-in, do not approve it; secure your account instead.',
      inputLabel: 'Confirm It Is You',
      inputType: 'confirm',
      ctaLabel: 'Yes, It Was Me',
      formAction: 'https://accounts.google.com/v3/signin/challenge/dp',
      primaryBias: 'Urgency/Fear',
      secondaryBias: 'Authority',
      debriefTitle: 'Authentic: an alarming alert can be real',
      debriefExplanation: 'The page and form are both on accounts.google.com, and you had just started the sign-in yourself. Approve only sign-ins you recognise. An unexpected prompt should be denied, even on a real domain.'
    },
    {
      id: 'GPB-RCT-10',
      region: 'Global_GenZ',
      targetBrand: 'Discord',
      groundTruth: 'LEGITIMATE',
      url: 'https://discord.com/oauth2/authorize?client_id=104829104&permissions=2048&scope=bot',
      senderContext: 'Browser tab opened from the "Add Bot" button you chose while setting up your own study-group server',
      headline: 'Add "StudyTimer Bot" to your server',
      bodyText: 'StudyTimer Bot is requesting permission to join your server "Acme Study Club". It will be able to: Send Messages. Choose Authorize to continue or close this tab to cancel.',
      inputLabel: 'Confirm Authorization',
      inputType: 'confirm',
      ctaLabel: 'Authorize Bot',
      formAction: 'https://discord.com/api/v9/oauth2/authorize',
      primaryBias: 'Trust/Familiarity',
      secondaryBias: 'None',
      debriefTitle: 'Authentic: a narrow permission on the real site',
      debriefExplanation: 'The host is discord.com and permissions=2048 asks only for Send Messages. A real consent screen can still add an unwanted bot, so check who made it and what it asks for.'
    }
  ];

  const battery = Object.freeze(scenarios.map((s) => Object.freeze(s)));

  root.GlobalPhishScenarios = battery;
  if (typeof module !== 'undefined' && module.exports) module.exports = battery;
})(typeof window !== 'undefined' ? window : globalThis);
