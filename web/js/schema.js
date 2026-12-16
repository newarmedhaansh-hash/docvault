// What each vault module stores, and how each field is validated.
import { parseTotp } from './otp.js';
const f = (k, label, kind = 'text', extra = {}) => ({ k, label, kind, ...extra });

export function luhn(value) {
  const d = value.replace(/[\s-]/g, '');
  if (!/^\d{12,19}$/.test(d)) return false;
  return [...d].reverse().reduce((sum, c, i) => {
    let n = Number(c);
    if (i % 2) { n *= 2; if (n > 9) n -= 9; }
    return sum + n;
  }, 0) % 10 === 0;
}
const must = (re, message) => (v) => (re.test(v.trim()) ? '' : message);
const isUrl = (v) => {
  try { return ['http:', 'https:'].includes(new URL(v).protocol) ? '' : 'Use an http or https address'; }
  catch { return 'Enter a full address, such as https://example.com'; }
};

const isTotp = (v) => { try { parseTotp(v); return ''; } catch (e) { return e.message; } };

const BANK = ['Bank account'], CARD = ['Payment card'];
const OTHER = ['Insurance', 'Tax record', 'Investment', 'Loan', 'Financial agreement', 'Payment information', 'Other'];

export const MODULES = {
  passwords: {
    type: 'password', title: 'Password Manager', noun: 'password', nameLabel: 'Website or application',
    categories: ['Website', 'Application', 'Email', 'Banking', 'Social media', 'Business', 'Wi-Fi', 'Server',
      'API key / secret', 'Database', 'Recovery codes', '2FA backup codes'],
    fields: [f('username', 'Username or email'), f('password', 'Password', 'password'),
      f('url', 'Website URL', 'url', { check: isUrl }),
      f('totp', 'Authenticator key for this site (optional)', 'totp', { check: isTotp,
        hint: 'Paste the setup key or otpauth link to generate its codes here. Keeping it beside the password is convenient but weaker than a separate app.' }),
      f('has2fa', 'Two-factor authentication is enabled on this account', 'check')],
  },
  documents: {
    type: 'document', title: 'Document Vault', noun: 'document', nameLabel: 'Document name', expiry: true, files: true,
    categories: ['Passport', 'National identity', 'Driving licence', 'Birth certificate', 'Academic certificate',
      'School record', 'Employment', 'Address verification', 'Contract', 'Agreement', 'Rental agreement', 'Property',
      'Insurance policy', 'Legal notice', 'Will and estate', 'Medical record', 'Travel document', 'Receipt', 'Invoice',
      'Warranty', 'Tax document', 'Membership certificate', 'Other'],
    fields: [f('docNumber', 'Document number', 'secret'), f('holder', 'Name on document'), f('issuer', 'Issued by'),
      f('issueDate', 'Issue date', 'date')],
  },
  identity: {
    type: 'identity', title: 'Identity Vault', noun: 'identity record', nameLabel: 'Record name', expiry: true, files: true,
    categories: ['Primary identity', 'Secondary identity', 'Travel identity', 'Professional identity', 'Family identity'],
    fields: [f('kind', 'Record type', 'select', { options: ['Passport', 'National ID', 'Driving licence', 'Tax ID',
      'Current address', 'Previous address', 'Emergency contact', 'Personal profile', 'Other number'] }),
      f('fullName', 'Full name'), f('number', 'Identification number', 'secret'), f('issuer', 'Issuing authority or country'),
      f('dob', 'Date of birth', 'date'), f('address', 'Address', 'textarea'), f('phone', 'Phone')],
    // Fields that count towards a record being complete, by record type.
    needs: (d) => (/address/i.test(d.fields.kind) ? ['fullName', 'address']
      : d.fields.kind === 'Emergency contact' ? ['fullName', 'phone']
        : d.fields.kind === 'Personal profile' ? ['fullName', 'dob'] : ['fullName', 'number']),
  },
  financial: {
    type: 'financial', title: 'Financial Vault', noun: 'financial record', nameLabel: 'Record name', expiry: true, files: true,
    categories: [...BANK, ...CARD, ...OTHER],
    note: 'CVV codes and PINs are deliberately not stored. Do not type them into notes.',
    fields: [
      f('bank', 'Bank', 'text', { only: BANK }), f('holder', 'Account holder', 'text', { only: BANK }),
      f('accountNumber', 'Account number', 'secret', { only: BANK, check: must(/^[\dA-Za-z\s-]{4,34}$/, 'Use 4–34 letters or digits') }),
      f('ifsc', 'IFSC code', 'text', { only: BANK, check: must(/^[A-Za-z]{4}0[A-Za-z0-9]{6}$/, 'IFSC looks like ABCD0123456') }),
      f('swift', 'SWIFT / BIC', 'text', { only: BANK, check: must(/^[A-Za-z]{6}[A-Za-z0-9]{2}([A-Za-z0-9]{3})?$/, 'SWIFT codes have 8 or 11 characters') }),
      f('cardholder', 'Cardholder name', 'text', { only: CARD }),
      f('cardNumber', 'Card number', 'secret', { only: CARD, check: (v) => (luhn(v) ? '' : 'That card number fails the checksum') }),
      f('cardExpiry', 'Card expiry (MM/YY)', 'text', { only: CARD, check: must(/^(0[1-9]|1[0-2])\/\d{2}$/, 'Use MM/YY') }),
      f('cardType', 'Card type', 'select', { only: CARD, options: ['Credit', 'Debit', 'Prepaid'] }),
      f('issuer', 'Issuing institution', 'text', { only: CARD }),
      f('billing', 'Billing address', 'textarea', { only: CARD }),
      f('institution', 'Institution', 'text', { only: OTHER }),
      f('reference', 'Policy, account or reference number', 'secret', { only: OTHER }),
    ],
  },
  notes: {
    type: 'note', title: 'Secure Notes', noun: 'note', nameLabel: 'Title', expiry: true, sensitive: true,
    categories: ['Personal', 'Journal', 'Confidential', 'Security', 'Instructions', 'Business', 'Recovery instructions', 'Reference'],
    fields: [f('content', 'Note (Markdown)', 'markdown')],
  },
  recovery: {
    type: 'recovery', title: 'Recovery Centre', noun: 'recovery record', nameLabel: 'Name', files: true,
    categories: ['2FA recovery codes', 'Backup authentication codes', 'Account recovery key', 'Password manager recovery',
      'Device recovery', 'Recovery contact', 'Recovery plan', 'Backup information'],
    fields: [f('account', 'Account or device'), f('codes', 'Codes or keys', 'secretarea'), f('instructions', 'Instructions', 'textarea')],
  },
};

export const moduleOf = (data) => Object.keys(MODULES).find((m) => MODULES[m].type === data.type);
export const fieldsFor = (mod, category) => MODULES[mod].fields.filter((x) => !x.only || x.only.includes(category));
export const mask = (v) => (v.length > 8 ? '•••• ' + v.slice(-4) : '••••••');
