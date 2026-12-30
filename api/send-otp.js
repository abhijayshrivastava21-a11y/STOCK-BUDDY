const crypto = require('crypto');

const OTP_SECRET = process.env.OTP_SECRET || 'stock-buddy-otp-hmac-secret-v1';

function signOtpToken(email, otp, expiresAt) {
  const payload = `${email.toLowerCase()}|${otp}|${expiresAt}`;
  const sig = crypto.createHmac('sha256', OTP_SECRET).update(payload).digest('hex');
  return Buffer.from(`${expiresAt}.${sig}`).toString('base64url');
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const { email, storeName, role } = req.body || {};
    const cleanEmail = String(email || '').trim().toLowerCase();

    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }

    const serviceId = process.env.EMAILJS_SERVICE_ID;
    const templateId = process.env.EMAILJS_TEMPLATE_ID;
    const publicKey = process.env.EMAILJS_PUBLIC_KEY;
    const privateKey = process.env.EMAILJS_PRIVATE_KEY;

    if (!serviceId || !templateId || !publicKey) {
      return res.status(500).json({
        error: 'EmailJS environment variables are not configured on Vercel yet.'
      });
    }

    const otp = String(crypto.randomInt(100000, 999999));
    const expiresAt = Date.now() + 5 * 60 * 1000;
    const otpToken = signOtpToken(cleanEmail, otp, expiresAt);

    const payload = {
      service_id: serviceId,
      template_id: templateId,
      user_id: publicKey,
      template_params: {
        to_email: cleanEmail,
        email: cleanEmail,
        otp_code: otp,
        passcode: otp,
        store_name: storeName || 'Stock Buddy Partner',
        role: role === 'wholesaler' ? 'Wholesaler' : 'Retailer'
      }
    };

    if (privateKey) {
      payload.accessToken = privateKey;
    }

    const emailRes = await fetch('https://api.emailjs.com/api/v1.0/email/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    const emailText = await emailRes.text();
    if (!emailRes.ok) {
      return res.status(502).json({
        error: `Email delivery failed: ${emailText}`
      });
    }

    return res.status(200).json({
      success: true,
      otpToken,
      expiresAt
    });
  } catch (err) {
    return res.status(500).json({
      error: err.message || 'Failed to send OTP email.'
    });
  }
};
