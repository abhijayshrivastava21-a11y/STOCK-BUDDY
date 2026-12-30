const crypto = require('crypto');

const OTP_SECRET = process.env.OTP_SECRET || 'stock-buddy-otp-hmac-secret-v1';

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const { email, otp, otpToken } = req.body || {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanOtp = String(otp || '').replace(/\D/g, '');

    if (!cleanEmail || cleanOtp.length !== 6 || !otpToken) {
      return res.status(400).json({ error: 'Invalid OTP verification request.' });
    }

    const decoded = Buffer.from(String(otpToken), 'base64url').toString('utf8');
    const [expiresStr, providedSig] = decoded.split('.');
    const expiresAt = Number(expiresStr);

    if (!expiresAt || !providedSig) {
      return res.status(400).json({ error: 'Invalid OTP session. Please request a new code.' });
    }

    if (Date.now() > expiresAt) {
      return res.status(400).json({ error: 'OTP expired. Click Resend code for a fresh code.' });
    }

    const payload = `${cleanEmail}|${cleanOtp}|${expiresAt}`;
    const expectedSig = crypto.createHmac('sha256', OTP_SECRET).update(payload).digest('hex');

    const a = Buffer.from(providedSig, 'hex');
    const b = Buffer.from(expectedSig, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ error: 'Incorrect 6-digit OTP. Please check your inbox and try again.' });
    }

    return res.status(200).json({
      verified: true,
      email: cleanEmail
    });
  } catch (err) {
    return res.status(500).json({
      error: err.message || 'Verification failed.'
    });
  }
};
