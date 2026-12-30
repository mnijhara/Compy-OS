import React from 'react';
import { FileText, Mail, RotateCcw, ShieldCheck } from 'lucide-react';

export type LegalPageKind = 'terms' | 'refunds' | 'privacy';

interface LegalSection {
  heading: string;
  paragraphs?: string[];
  bullets?: string[];
}

interface LegalDocument {
  title: string;
  intro: string;
  icon: React.ComponentType<{ className?: string; 'aria-hidden'?: boolean | 'true' | 'false' }>;
  sections: LegalSection[];
}

const CONTACT_EMAIL = 'hello@complyos.online';
const LAST_UPDATED = '30 December 2026';

const DOCUMENTS: Record<LegalPageKind, LegalDocument> = {
  terms: {
    title: 'Terms of Service',
    intro:
      'These terms explain what Comply OS does, what it does not promise, and the rules for using it. We have written them in plain language. If anything is unclear, email us before you subscribe.',
    icon: FileText,
    sections: [
      {
        heading: '1. What Comply OS is',
        paragraphs: [
          'Comply OS (complyos.online) is a defensive security-checking tool. It provides a free read-only website scan (public security headers, TLS certificate, redirects and email DNS records such as SPF, DMARC, DKIM, CAA and MX), organisation scans (free for up to 3 sites; paid plans cover more), local code and release checks that run in your browser, vendor fix links you can send to the person who owns a fix, and paid subscriptions that re-scan your domains on a schedule and alert you when something changes.',
        ],
      },
      {
        heading: '2. Only scan what you are authorised to check',
        paragraphs: [
          'You may only scan websites, domains and codebases that you own or that you have clear permission to check. By starting a scan you confirm that you are authorised to do so.',
        ],
        bullets: [
          'Do not use Comply OS to probe, attack, disrupt or gain unauthorised access to any system.',
          'Do not use scan results to exploit a weakness in someone else’s website. If you find a problem on a site you do not own, tell the owner.',
          'We may block domains, accounts or IP addresses that misuse the service.',
        ],
      },
      {
        heading: '3. What the free scan covers — and what it does not',
        paragraphs: [
          'The free website scan checks only information that is already public: response headers, the TLS certificate, HTTP-to-HTTPS redirects, publicly exposed paths, server banners and email DNS records. It does not log in to your site, test authenticated flows, review your application logic, APIs, databases or source code, and it cannot discover custom DKIM selectors.',
          'A grade is a snapshot at the moment of the scan, based on the scoring version shown on the report. It is a starting point for fixing problems, not a certificate that your website is secure.',
        ],
      },
      {
        heading: '4. Subscriptions and billing',
        bullets: [
          'Until checkout is switched on, paid plans are a waitlist only: joining the waitlist takes no payment, asks for no card or UPI details, and creates no subscription. We will email you before any payment is ever taken.',
          'Once checkout is live, paid plans (Growth and Business) are subscriptions billed in Indian Rupees (INR) through Razorpay, which supports UPI, cards and netbanking. We never see or store your card or UPI credentials.',
          'Prices shown on the Pricing page exclude GST. GST, where applicable, is added at checkout, and you receive a GST invoice for each charge.',
          'Subscriptions renew automatically at the end of each monthly or annual period until you cancel. Razorpay sends a pre-debit notification before each renewal charge, as required for recurring payments in India.',
          'You can cancel at any time from your account page or by emailing us. Cancellation stops future renewals; access continues until the end of the period you have already paid for. See our Refunds & Cancellation page for the money-back terms.',
          'If a renewal payment fails, we may retry it and will notify you. If payment still cannot be collected, monitoring may be paused or the subscription cancelled.',
          'We may change plan prices with at least 30 days’ notice by email. A price change applies from your next renewal, never mid-period.',
        ],
      },
      {
        heading: '5. Acceptable use',
        bullets: [
          'No scanning at a volume or frequency that degrades the service for others; automated bulk scanning needs our written permission.',
          'No reselling or white-labelling reports as your own audit unless your plan includes it.',
          'No attempting to bypass plan limits, payment, or access controls.',
          'No uploading unlawful content. Code checks run in your browser, but anything you send us (for example by email) must be lawful to share.',
        ],
      },
      {
        heading: '6. No guarantee of security or compliance',
        paragraphs: [
          'Comply OS helps you find common, publicly visible weaknesses and configuration drift. It does not guarantee that your website, email or code is secure, that you will not suffer a breach or outage, or that you comply with any law or standard — including the DPDP Act and Rules, CERT-In directions, or RBI/SEBI requirements. Compliance mapping in reports is guidance to discuss with your auditor or legal adviser, not a legal opinion.',
          'You remain responsible for your systems, your fixes, and verifying changes before and after you apply them.',
        ],
      },
      {
        heading: '7. Vendor fix links and dashboard',
        paragraphs: [
          'When you send a fix to a vendor, the link itself carries that one fix — domain, finding, exact record and due date — in the part of the URL after the # sign. That fragment is not sent to our server and the assignment is not stored by us. Anyone with the link can open it without an account, so treat it like the fix details it contains and share it only with the vendor who owns the fix. Links expire, and a fix is closed only when a rescan confirms it — a vendor marking it done is not proof on its own.',
          'Your dashboard of assigned fixes is stored in your own browser until account sync is switched on. Clearing browser storage removes it, and it will not appear on another device.',
        ],
      },
      {
        heading: '8. Availability and changes to the service',
        paragraphs: [
          'We work to keep Comply OS available and accurate, but scans depend on third-party DNS, networks and the target website itself, so occasional delays, incomplete results or downtime can happen. We may add, change or remove checks; scoring changes are versioned and shown on each report.',
        ],
      },
      {
        heading: '9. Liability',
        paragraphs: [
          'To the maximum extent permitted by Indian law, Comply OS is provided “as is” without warranties of any kind. Our total liability arising from the service is capped at the subscription fees you paid us in the three months before the event giving rise to the claim. We are not liable for indirect or consequential losses, including lost profits, lost data or business interruption. Nothing in these terms limits liability that cannot be limited under applicable law.',
        ],
      },
      {
        heading: '10. Governing law',
        paragraphs: [
          'These terms are governed by the laws of India. Disputes will first be attempted to be resolved in good faith by email; failing that, they are subject to the jurisdiction of the competent courts in India.',
        ],
      },
      {
        heading: '11. Changes to these terms',
        paragraphs: [
          'If we make a material change, we will update the date at the top of this page and, for subscribers, notify you by email before it takes effect. Continuing to use Comply OS after that means you accept the updated terms.',
        ],
      },
    ],
  },
  refunds: {
    title: 'Refunds & Cancellation',
    intro:
      'Cancel whenever you like. Until checkout is switched on, joining the waitlist takes no payment, so there is nothing to refund. Once subscriptions are live, this page explains exactly what happens to your access and your money when you cancel.',
    icon: RotateCcw,
    sections: [
      {
        heading: '1. Cancel anytime',
        paragraphs: [
          'You can cancel your subscription at any time, without giving a reason and without a cancellation fee. There is no lock-in and no retention call.',
        ],
        bullets: [
          'From your account page: sign in with your email, find the subscription, and choose Cancel.',
          `By email: write to ${CONTACT_EMAIL} from the email address on the subscription and tell us the domain. We will confirm cancellation by reply.`,
        ],
      },
      {
        heading: '2. Access after cancellation',
        paragraphs: [
          'Cancellation stops the next renewal. Your monitoring and alerts continue until the end of the monthly or annual period you have already paid for, and then stop. We do not charge you again after you cancel.',
        ],
      },
      {
        heading: '3. 14-day money-back on your first payment',
        paragraphs: [
          'If Comply OS is not right for you, email us within 14 days of your first subscription payment and we will refund that payment in full. This applies once, to the first payment on a new subscription.',
        ],
      },
      {
        heading: '4. Other refunds',
        bullets: [
          'After the first 14 days, we do not refund partial periods — for example, cancelling halfway through a month or year does not refund the unused half. Your access simply runs to the period end.',
          'Duplicate charges are always refunded in full.',
          'If a charge succeeded but the service was not provided because of a fault on our side, we will refund that charge or extend your period by the time lost — your choice.',
          'If you believe a charge is wrong, contact us first. We would rather fix it directly than have you raise a bank dispute, which can take much longer.',
        ],
      },
      {
        heading: '5. How and when refunds are paid',
        paragraphs: [
          'Approved refunds are sent back to the original payment method (the same UPI account, card or bank account) through Razorpay. They typically appear within 5–7 business days after we approve them, depending on your bank. We will email you when the refund is initiated, with the Razorpay refund reference.',
        ],
      },
      {
        heading: '6. Renewal reminders',
        paragraphs: [
          'Razorpay sends a pre-debit notification before each automatic renewal, so a renewal should never be a surprise. If you no longer need monitoring, cancel before the renewal date and you will not be charged.',
        ],
      },
      {
        heading: '7. Enterprise and one-time work',
        paragraphs: [
          'Enterprise, self-hosted and one-time deep-audit engagements follow the refund terms in their individual order or agreement. If no separate terms were agreed, this page applies.',
        ],
      },
    ],
  },
  privacy: {
    title: 'Privacy Policy',
    intro:
      'Comply OS is built to need as little of your data as possible. This page explains, in plain language, what leaves your device, what we store, and the rights you have over it.',
    icon: ShieldCheck,
    sections: [
      {
        heading: '1. What leaves your device',
        paragraphs: [
          'There are two different tools, with two different promises:',
        ],
        bullets: [
          'Website and organisation scans: you give us a domain. Our server fetches only what is already public for that domain — security headers, the TLS certificate and email DNS records — and returns the result to your browser. No login, no code.',
          'Code and release checks: your files are read and checked entirely inside your browser tab. Nothing is uploaded to us. You can verify this in your browser’s developer tools, or load the page, disconnect from the internet, and run the checks offline.',
        ],
      },
      {
        heading: '2. What we store',
        bullets: [
          'Free scan: results stay in your browser. We do not store your free-scan reports on our server.',
          'Account: your email address, a hashed sign-in (magic-link) token, and your session, so you can sign in without a password.',
          'Monitored domains: the domain(s) you ask us to watch, scan snapshots of their public headers/TLS/email DNS, and the alert email address — kept while monitoring is active.',
          'Subscription: your plan, subscription status and Razorpay subscription/payment IDs, so we can activate, renew and invoice your plan. Never card or UPI credentials.',
          'Vendor fix links: the fix data travels inside the link fragment (after the # sign), which browsers do not send to our server. We do not store vendor assignments server-side.',
          'Dashboard: your assigned-fix list is stored in your own browser until account sync is switched on.',
          'Waitlist and contact requests: the email address, domain and note you send us. Joining the waitlist takes no payment.',
          'Basic server logs (IP address, time, page requested) for security and abuse prevention, kept for a short period.',
        ],
      },
      {
        heading: '3. Payments',
        paragraphs: [
          'Payments are processed by Razorpay. Your card, UPI and bank details go directly to Razorpay under its own privacy policy — we never see, receive or store them. We receive only payment confirmations (such as subscription status and the amount paid) so we can activate and invoice your plan.',
        ],
      },
      {
        heading: '4. Cookies and browser storage',
        paragraphs: [
          'Comply OS does not use advertising or cross-site tracking cookies. We use your browser’s local storage to remember things on your own device — for example your scan settings, local audit history, your dashboard of assigned vendor fixes, and your account sign-in session. Clearing your browser storage removes this data from your device.',
        ],
      },
      {
        heading: '5. How we use your data',
        bullets: [
          'To run the scans, monitoring and alerts you asked for.',
          'To send service emails: sign-in links, alert notifications, invoices and renewal notices. We do not sell your data or send marketing email without your consent.',
          'To prevent abuse, such as scanning sites without authorisation or hammering the service.',
          'To meet legal obligations, including tax and accounting records for payments.',
        ],
      },
      {
        heading: '6. How long we keep it',
        bullets: [
          'Subscription and alert data: for as long as your subscription is active, and for a reasonable period afterwards so you can reactivate or ask questions about past reports.',
          'Payment and invoice records: as long as Indian tax and accounting law requires.',
          'Server logs: a short rolling period, then deleted.',
          'Early-access leads: until launch communications are complete or you ask us to delete them.',
        ],
      },
      {
        heading: '7. Your rights under the DPDP Act',
        paragraphs: [
          'Under India’s Digital Personal Data Protection Act, you have the right to know what personal data we hold about you, to correct it, to ask for it to be deleted, and to withdraw consent where processing is based on consent. To exercise any of these, email us from the address concerned and we will respond within a reasonable time.',
          'Deleting your account data stops monitoring and alerts. Records we must keep by law (such as tax invoices) are retained only for that purpose.',
        ],
      },
      {
        heading: '8. Security',
        paragraphs: [
          'Subscription records are stored outside the publicly accessible web root, access is limited, payment webhooks are signature-verified, and the site is served over HTTPS with a strict content security policy. No system is perfect, but we deliberately hold so little data that there is very little to lose.',
        ],
      },
      {
        heading: '9. Children',
        paragraphs: [
          'Comply OS is a business tool and is not directed at children. Please do not create a subscription for a child.',
        ],
      },
      {
        heading: '10. Changes',
        paragraphs: [
          'If this policy changes materially, we will update the date at the top of this page and notify subscribers by email.',
        ],
      },
    ],
  },
};

export function LegalPage({ page }: { page: LegalPageKind }) {
  const doc = DOCUMENTS[page];
  const Icon = doc.icon;

  return (
    <main className="mx-auto w-full max-w-[760px] px-4 py-10 sm:px-6 sm:py-14">
      <div className="flex items-start gap-3.5">
        <span className="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-[#eff4ff] text-[#1d4ed8]">
          <Icon className="h-5 w-5" aria-hidden="true" />
        </span>
        <div>
          <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#0f172a] sm:text-[34px]">
            {doc.title}
          </h1>
          <p className="mt-1 text-[13.5px] font-medium text-[#64748b]">
            Comply OS · complyos.online · Last updated {LAST_UPDATED}
          </p>
        </div>
      </div>

      <p className="mt-6 text-[16px] leading-relaxed text-[#334155]">{doc.intro}</p>

      <div className="mt-4 divide-y divide-[#e5e7eb]">
        {doc.sections.map((section) => (
          <section key={section.heading} className="py-6">
            <h2 className="text-[18px] font-bold tracking-[-0.01em] text-[#0f172a]">
              {section.heading}
            </h2>
            {section.paragraphs?.map((paragraph) => (
              <p key={paragraph.slice(0, 48)} className="mt-2.5 text-[15px] leading-relaxed text-[#475569]">
                {paragraph}
              </p>
            ))}
            {section.bullets && (
              <ul className="mt-3 space-y-2">
                {section.bullets.map((bullet) => (
                  <li key={bullet.slice(0, 48)} className="flex items-start gap-2.5 text-[15px] leading-relaxed text-[#475569]">
                    <span className="mt-[9px] h-1.5 w-1.5 shrink-0 rounded-full bg-[#1d4ed8]" aria-hidden="true" />
                    <span>{bullet}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        ))}
      </div>

      <aside className="mt-2 flex flex-col gap-3 rounded-2xl border border-[#e5e7eb] bg-white p-5 sm:flex-row sm:items-center">
        <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-[#f0fdf4] text-[#15803d]">
          <Mail className="h-5 w-5" aria-hidden="true" />
        </span>
        <p className="text-[14.5px] leading-relaxed text-[#475569]">
          Questions about this page, your subscription, or your data? Email{' '}
          <a
            href={`mailto:${CONTACT_EMAIL}`}
            className="font-semibold text-[#1d4ed8] underline-offset-4 hover:underline"
          >
            {CONTACT_EMAIL}
          </a>{' '}
          and a human will reply.
        </p>
      </aside>
    </main>
  );
}

export default LegalPage;
