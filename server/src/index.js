import 'dotenv/config';
import express from 'express';
import mongoose from 'mongoose';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import nodemailer from 'nodemailer';
import { z } from 'zod';

const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_URL || 'http://localhost:5173', credentials: true }));
app.use(express.json({ limit: '100kb' }));
app.use(cookieParser());
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false }));

const strongPassword = z.string().min(10).regex(/[a-z]/).regex(/[A-Z]/).regex(/[0-9]/).regex(/[^A-Za-z0-9]/);
const otpSchema = z.object({ email: z.string().email(), otp: z.string().length(6) });

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ['user', 'admin'], default: 'user' },
  isVerified: { type: Boolean, default: false },
  isActive: { type: Boolean, default: true },
  failedLoginAttempts: { type: Number, default: 0 },
  lockUntil: Date,
  otpHash: { type: String, select: false },
  otpExpires: Date,
  otpAttempts: { type: Number, default: 0 },
  otpPurpose: { type: String, enum: ['verify', 'reset'] },
  otpLastSent: Date,
  lastLoginAt: Date,
  knownDevices: [{ type: String }],
  passwordChangedAt: Date
}, { timestamps: true });

const sessionSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  refreshHash: { type: String, required: true, select: false },
  familyId: { type: String, required: true },
  device: String,
  ip: String,
  expiresAt: { type: Date, required: true, index: true },
  revokedAt: Date
}, { timestamps: true });

const auditSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  actor: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  type: { type: String, required: true, index: true },
  status: { type: String, enum: ['success', 'failure', 'warning'], default: 'success', index: true },
  message: String,
  ip: String,
  device: String,
  metadata: { type: mongoose.Schema.Types.Mixed, default: {} }
}, { timestamps: true });

const loginSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  success: { type: Boolean, required: true, index: true },
  ip: String,
  device: String,
  reason: String
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Session = mongoose.model('Session', sessionSchema);
const Audit = mongoose.model('Audit', auditSchema);
const LoginEvent = mongoose.model('LoginEvent', loginSchema);

async function audit({ user, actor, type, status = 'success', message, req, metadata = {} }) {
  return Audit.create({ user, actor, type, status, message, ip: req?.ip, device: req?.headers?.['user-agent'], metadata });
}

function hashValue(value) { return crypto.createHash('sha256').update(value).digest('hex'); }
function randomOtp() { return String(crypto.randomInt(100000, 1000000)); }
function cookieOptions(maxAge) {
  return { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge, path: '/' };
}
function accessToken(user) {
  return jwt.sign({ sub: user._id.toString(), role: user.role }, process.env.JWT_ACCESS_SECRET || 'development-access-secret', { expiresIn: '15m' });
}
function refreshToken(user, sessionId, familyId) {
  return jwt.sign({ sub: user._id.toString(), sid: sessionId, fid: familyId }, process.env.JWT_REFRESH_SECRET || 'development-refresh-secret', { expiresIn: '7d' });
}
async function createSession(user, req) {
  const familyId = crypto.randomUUID();
  const session = await Session.create({
    user: user._id, familyId, refreshHash: 'pending', expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    device: req.headers['user-agent']?.slice(0, 180), ip: req.ip
  });
  const token = refreshToken(user, session._id.toString(), familyId);
  session.refreshHash = hashValue(token);
  await session.save();
  return { session, token };
}
async function auth(req, res, next) {
  const token = req.cookies?.sg_access;
  if (!token) return res.status(401).json({ message: 'Authentication required' });
  try {
    const payload = jwt.verify(token, process.env.JWT_ACCESS_SECRET || 'development-access-secret');
    const user = await User.findById(payload.sub);
    if (!user || !user.isActive) return res.status(401).json({ message: 'Authentication required' });
    req.user = user;
    next();
  } catch {
    res.status(401).json({ message: 'Authentication required' });
  }
}
function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ message: 'Administrator access required' });
  next();
}

async function sendOtp(email, otp) {
  if (!process.env.SMTP_HOST) {
    console.log(`SecureGate OTP for ${email}: ${otp}`);
    return;
  }
  const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587),
    secure: Number(process.env.SMTP_PORT) === 465,
    auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined
  });
  await transporter.sendMail({ from: process.env.EMAIL_FROM, to: email, subject: 'Your SecureGate verification code', text: `Your code is ${otp}. It expires in 10 minutes.` });
}

app.get('/api/health', (_req, res) => res.json({ status: 'ok', service: 'SecureGate API' }));

app.post('/api/auth/register', async (req, res) => {
  try {
    const data = z.object({ name: z.string().trim().min(2), email: z.string().email(), password: strongPassword, terms: z.literal(true) }).parse(req.body);
    const email = data.email.toLowerCase();
    if (await User.findOne({ email })) return res.status(409).json({ message: 'An account with this email already exists' });
    const otp = randomOtp();
    const user = await User.create({
      name: data.name, email, passwordHash: await bcrypt.hash(data.password, 12),
      otpHash: hashValue(otp), otpExpires: new Date(Date.now() + 10 * 60 * 1000), otpAttempts: 0, otpPurpose: 'verify', otpLastSent: new Date()
    });
    await sendOtp(email, otp);
    await audit({ user: user._id, type: 'registration', message: 'User registration completed', req });
    res.status(201).json({ message: 'Registration successful. Check your email for a verification code.' });
  } catch (error) {
    if (error instanceof z.ZodError) return res.status(400).json({ message: error.issues[0].message });
    res.status(500).json({ message: 'Unable to register account' });
  }
});

app.post('/api/auth/send-verification', async (req, res) => {
  try {
    const { email } = z.object({ email: z.string().email() }).parse(req.body);
    const user = await User.findOne({ email: email.toLowerCase() }).select('+otpLastSent');
    if (user && !user.isVerified) {
      if (user.otpLastSent && Date.now() - user.otpLastSent.getTime() < 60 * 1000) {
        return res.status(429).json({ message: 'Please wait before requesting another code' });
      }
      const otp = randomOtp();
      user.otpHash = hashValue(otp); user.otpExpires = new Date(Date.now() + 10 * 60 * 1000);
      user.otpAttempts = 0; user.otpPurpose = 'verify'; user.otpLastSent = new Date();
      await user.save(); await sendOtp(user.email, otp);
    }
    res.json({ message: 'If the account exists, a verification code has been sent.' });
  } catch (error) {
    res.status(error instanceof z.ZodError ? 400 : 500).json({ message: 'Unable to process request' });
  }
});

app.post('/api/auth/verify', async (req, res) => {
  try {
    const data = otpSchema.parse(req.body);
    const user = await User.findOne({ email: data.email.toLowerCase() }).select('+otpHash +otpExpires +otpAttempts');
    if (!user || user.isVerified || user.otpPurpose !== 'verify') return res.status(400).json({ message: 'Invalid or expired verification code' });
    if (user.otpExpires < new Date() || user.otpAttempts >= 5) return res.status(400).json({ message: 'Invalid or expired verification code' });
    if (hashValue(data.otp) !== user.otpHash) {
      user.otpAttempts += 1; await user.save();
      await audit({ user: user._id, type: 'otp_verification', status: 'failure', message: 'OTP verification failed', req });
      return res.status(400).json({ message: 'Invalid or expired verification code' });
    }
    user.isVerified = true; user.otpHash = undefined; user.otpExpires = undefined; user.otpAttempts = 0;
    await user.save();
    await audit({ user: user._id, type: 'email_verification', message: 'Email address verified', req });
    res.json({ message: 'Email verified successfully' });
  } catch (error) {
    res.status(error instanceof z.ZodError ? 400 : 500).json({ message: 'Unable to verify code' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const data = z.object({ email: z.string().email(), password: z.string().min(1), remember: z.boolean().optional() }).parse(req.body);
    const email = data.email.toLowerCase();
    const user = await User.findOne({ email }).select('+passwordHash');
    const fail = async (reason) => {
      if (user) {
        user.failedLoginAttempts += 1;
        if (user.failedLoginAttempts >= 5) {
          user.lockUntil = new Date(Date.now() + 15 * 60 * 1000);
          await audit({ user: user._id, type: 'account_lock', status: 'warning', message: 'Account temporarily locked', req });
        }
        await user.save();
        await LoginEvent.create({ user: user._id, success: false, ip: req.ip, device: req.headers['user-agent'], reason });
        await audit({ user: user._id, type: 'login', status: 'failure', message: 'Login failed', req });
      }
      return res.status(401).json({ message: 'Invalid email or password' });
    };
    if (!user || !user.isActive) return fail('invalid_credentials');
    if (user.lockUntil && user.lockUntil > new Date()) return fail('account_locked');
    if (!await bcrypt.compare(data.password, user.passwordHash)) return fail('invalid_credentials');
    if (!user.isVerified) return res.status(403).json({ message: 'Please verify your email before signing in' });
    user.failedLoginAttempts = 0; user.lockUntil = undefined; user.lastLoginAt = new Date();
    const device = req.headers['user-agent']?.slice(0, 180) || 'Unknown device';
    if (!user.knownDevices.includes(device)) user.knownDevices.push(device);
    await user.save();
    const { session, token } = await createSession(user, req);
    await LoginEvent.create({ user: user._id, success: true, ip: req.ip, device });
    await audit({ user: user._id, type: 'login', message: 'Login successful', req });
    res.cookie('sg_access', accessToken(user), cookieOptions(data.remember ? 24 * 60 * 60 * 1000 : 15 * 60 * 1000));
    res.cookie('sg_refresh', token, cookieOptions(7 * 24 * 60 * 60 * 1000));
    res.json({ user: { id: user._id, name: user.name, email: user.email, role: user.role, isVerified: user.isVerified }, sessionId: session._id });
  } catch (error) {
    res.status(error instanceof z.ZodError ? 400 : 500).json({ message: 'Unable to sign in' });
  }
});

app.post('/api/auth/forgot', async (req, res) => {
  try {
    const { email } = z.object({ email: z.string().email() }).parse(req.body);
    const user = await User.findOne({ email: email.toLowerCase() }).select('+otpLastSent');
    if (user) {
      if (user.otpLastSent && Date.now() - user.otpLastSent.getTime() < 60 * 1000) return res.status(429).json({ message: 'Please wait before requesting another code' });
      const otp = randomOtp();
      user.otpHash = hashValue(otp); user.otpExpires = new Date(Date.now() + 10 * 60 * 1000);
      user.otpAttempts = 0; user.otpPurpose = 'reset'; user.otpLastSent = new Date();
      await user.save(); await sendOtp(user.email, otp);
      await audit({ user: user._id, type: 'password_reset', status: 'warning', message: 'Password reset code requested', req });
    }
    res.json({ message: 'If the account exists, a password reset code has been sent.' });
  } catch (error) {
    res.status(error instanceof z.ZodError ? 400 : 500).json({ message: 'Unable to process request' });
  }
});

app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const data = z.object({ email: z.string().email(), otp: z.string().length(6), password: strongPassword }).parse(req.body);
    const user = await User.findOne({ email: data.email.toLowerCase() }).select('+otpHash +otpExpires +otpAttempts');
    if (!user || user.otpPurpose !== 'reset' || user.otpExpires < new Date() || user.otpAttempts >= 5) return res.status(400).json({ message: 'Invalid or expired reset code' });
    if (hashValue(data.otp) !== user.otpHash) {
      user.otpAttempts += 1; await user.save();
      return res.status(400).json({ message: 'Invalid or expired reset code' });
    }
    user.passwordHash = await bcrypt.hash(data.password, 12); user.passwordChangedAt = new Date();
    user.otpHash = undefined; user.otpExpires = undefined; user.otpAttempts = 0;
    await user.save();
    await Session.updateMany({ user: user._id, revokedAt: null }, { $set: { revokedAt: new Date() } });
    await audit({ user: user._id, type: 'password_reset', message: 'Password reset successful; sessions revoked', req });
    res.clearCookie('sg_access', { path: '/' }); res.clearCookie('sg_refresh', { path: '/' });
    res.json({ message: 'Password reset successfully. Please sign in again.' });
  } catch (error) {
    res.status(error instanceof z.ZodError ? 400 : 500).json({ message: 'Unable to reset password' });
  }
});

app.post('/api/auth/logout', auth, async (req, res) => {
  const refresh = req.cookies.sg_refresh;
  if (refresh) {
    const session = await Session.findOne({ refreshHash: hashValue(refresh), user: req.user._id });
    if (session) { session.revokedAt = new Date(); await session.save(); }
  }
  await audit({ user: req.user._id, type: 'logout', message: 'User logged out', req });
  res.clearCookie('sg_access', { path: '/' }); res.clearCookie('sg_refresh', { path: '/' });
  res.json({ message: 'Logged out successfully' });
});

app.post('/api/auth/refresh', async (req, res) => {
  const token = req.cookies.sg_refresh;
  if (!token) return res.status(401).json({ message: 'Session expired' });
  try {
    const payload = jwt.verify(token, process.env.JWT_REFRESH_SECRET || 'development-refresh-secret');
    const session = await Session.findOne({ _id: payload.sid, refreshHash: hashValue(token), revokedAt: null, expiresAt: { $gt: new Date() } });
    if (!session) return res.status(401).json({ message: 'Session expired or reused' });
    const user = await User.findById(payload.sub);
    if (!user || !user.isActive) return res.status(401).json({ message: 'Session expired' });
    const newToken = refreshToken(user, session._id.toString(), payload.fid);
    session.refreshHash = hashValue(newToken); await session.save();
    res.cookie('sg_access', accessToken(user), cookieOptions(15 * 60 * 1000));
    res.cookie('sg_refresh', newToken, cookieOptions(7 * 24 * 60 * 60 * 1000));
    res.json({ authenticated: true });
  } catch {
    res.clearCookie('sg_access', { path: '/' }); res.clearCookie('sg_refresh', { path: '/' });
    res.status(401).json({ message: 'Session expired' });
  }
});

app.get('/api/me', auth, async (req, res) => {
  const [activeSessions, loginEvents, alerts] = await Promise.all([
    Session.countDocuments({ user: req.user._id, revokedAt: null, expiresAt: { $gt: new Date() } }),
    LoginEvent.find({ user: req.user._id }).sort({ createdAt: -1 }).limit(10).lean(),
    Audit.find({ user: req.user._id, status: { $in: ['warning', 'failure'] } }).sort({ createdAt: -1 }).limit(10).lean()
  ]);
  const score = (req.user.isVerified ? 40 : 0) + (req.user.passwordChangedAt ? 30 : 20) + (activeSessions <= 3 ? 20 : 10) + (alerts.length === 0 ? 10 : 5);
  res.json({
    user: { id: req.user._id, name: req.user.name, email: req.user.email, role: req.user.role, isVerified: req.user.isVerified, isActive: req.user.isActive, lastLoginAt: req.user.lastLoginAt },
    loginEvents, alerts, activeSessions,
    security: { score: Math.min(score, 100), level: score >= 80 ? 'Strong' : score >= 60 ? 'Good' : 'Needs attention' }
  });
});

app.patch('/api/me/profile', auth, async (req, res) => {
  try {
    const data = z.object({ name: z.string().trim().min(2).max(80) }).parse(req.body);
    req.user.name = data.name; await req.user.save();
    await audit({ user: req.user._id, actor: req.user._id, type: 'profile_update', message: 'Profile updated', req });
    res.json({ user: { id: req.user._id, name: req.user.name, email: req.user.email, role: req.user.role, isVerified: req.user.isVerified } });
  } catch (error) {
    res.status(error instanceof z.ZodError ? 400 : 500).json({ message: 'Unable to update profile' });
  }
});

app.patch('/api/me/password', auth, async (req, res) => {
  try {
    const data = z.object({ currentPassword: z.string().min(1), password: strongPassword }).parse(req.body);
    const user = await User.findById(req.user._id).select('+passwordHash');
    if (!await bcrypt.compare(data.currentPassword, user.passwordHash)) return res.status(400).json({ message: 'Current password is incorrect' });
    user.passwordHash = await bcrypt.hash(data.password, 12); user.passwordChangedAt = new Date(); await user.save();
    await Session.updateMany({ user: user._id, revokedAt: null }, { $set: { revokedAt: new Date() } });
    await audit({ user: user._id, type: 'password_change', message: 'Password changed and all sessions revoked', req });
    res.clearCookie('sg_access', { path: '/' }); res.clearCookie('sg_refresh', { path: '/' });
    res.json({ message: 'Password changed. Please sign in again.' });
  } catch (error) {
    res.status(error instanceof z.ZodError ? 400 : 500).json({ message: 'Unable to change password' });
  }
});

app.get('/api/sessions', auth, async (req, res) => {
  const sessions = await Session.find({ user: req.user._id, revokedAt: null, expiresAt: { $gt: new Date() } }).sort({ createdAt: -1 }).lean();
  res.json(sessions.map(({ _id, device, ip, createdAt, expiresAt }) => ({ id: _id, device, ip, createdAt, expiresAt })));
});

app.delete('/api/sessions/:id', auth, async (req, res) => {
  const result = await Session.updateOne({ _id: req.params.id, user: req.user._id, revokedAt: null }, { $set: { revokedAt: new Date() } });
  if (!result.modifiedCount) return res.status(404).json({ message: 'Session not found' });
  await audit({ user: req.user._id, type: 'session_revocation', message: 'Individual session revoked', req });
  res.json({ message: 'Session revoked' });
});

app.post('/api/sessions/revoke-other', auth, async (req, res) => {
  const refresh = req.cookies.sg_refresh;
  const current = refresh ? await Session.findOne({ refreshHash: hashValue(refresh), user: req.user._id }) : null;
  await Session.updateMany({ user: req.user._id, revokedAt: null, _id: { $ne: current?._id } }, { $set: { revokedAt: new Date() } });
  await audit({ user: req.user._id, type: 'session_revocation', message: 'Other sessions revoked', req });
  res.json({ message: 'Other sessions revoked' });
});

app.get('/api/admin/stats', auth, adminOnly, async (_req, res) => {
  const [totalUsers, activeUsers, verifiedUsers, lockedUsers, activeSessions, failedLogins, suspiciousEvents, audits] = await Promise.all([
    User.countDocuments({}),
    User.countDocuments({ isActive: true }),
    User.countDocuments({ isVerified: true }),
    User.countDocuments({ lockUntil: { $gt: new Date() } }),
    Session.countDocuments({ revokedAt: null, expiresAt: { $gt: new Date() } }),
    LoginEvent.countDocuments({ success: false }),
    Audit.countDocuments({ status: 'warning' }),
    Audit.countDocuments({})
  ]);
  const registrations = await User.aggregate([
    { $match: { createdAt: { $gte: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000) } } },
    { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } }, count: { $sum: 1 } } },
    { $sort: { _id: 1 } }
  ]);
  const loginTrend = await LoginEvent.aggregate([
    { $match: { createdAt: { $gte: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000) } } },
    { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } }, success: { $sum: { $cond: ['$success', 1, 0] } }, failed: { $sum: { $cond: ['$success', 0, 1] } } } },
    { $sort: { _id: 1 } }
  ]);
  res.json({
    totalUsers, activeUsers, inactiveUsers: totalUsers - activeUsers, verifiedUsers, unverifiedUsers: totalUsers - verifiedUsers,
    lockedUsers, activeSessions, failedLogins, suspiciousEvents, auditCount: audits,
    successfulLogins: await LoginEvent.countDocuments({ success: true }), registrations, loginTrend
  });
});

app.get('/api/admin/users', auth, adminOnly, async (req, res) => {
  const query = {};
  if (req.query.search) query.$or = [{ name: { $regex: req.query.search, $options: 'i' } }, { email: { $regex: req.query.search, $options: 'i' } }];
  if (req.query.status === 'active') query.isActive = true;
  if (req.query.status === 'inactive') query.isActive = false;
  if (req.query.status === 'verified') query.isVerified = true;
  if (req.query.status === 'unverified') query.isVerified = false;
  const users = await User.find(query).sort({ createdAt: -1 }).limit(100).lean();
  res.json(users.map(({ _id, name, email, role, isVerified, isActive, failedLoginAttempts, lockUntil, lastLoginAt, createdAt }) =>
    ({ id: _id, name, email, role, isVerified, isActive, failedLoginAttempts, lockUntil, lastLoginAt, createdAt })));
});

app.patch('/api/admin/users/:id', auth, adminOnly, async (req, res) => {
  const target = await User.findById(req.params.id);
  if (!target) return res.status(404).json({ message: 'User not found' });
  if (target._id.toString() === req.user._id.toString() && req.body.role && req.body.role !== target.role) {
    return res.status(403).json({ message: 'You cannot change your own role' });
  }
  const update = z.object({ isActive: z.boolean().optional(), isVerified: z.boolean().optional(), role: z.enum(['user', 'admin']).optional() }).parse(req.body);
  Object.assign(target, update); await target.save();
  await audit({ user: target._id, actor: req.user._id, type: 'admin_account_change', message: 'Administrator updated user account', req, metadata: update });
  res.json({ message: 'User updated' });
});

app.get('/api/admin/events', auth, adminOnly, async (req, res) => {
  const query = {};
  if (req.query.type) query.type = req.query.type;
  if (req.query.status) query.status = req.query.status;
  if (req.query.from) query.createdAt = { $gte: new Date(req.query.from) };
  const events = await Audit.find(query).populate('user', 'name email').sort({ createdAt: -1 }).limit(200).lean();
  res.json(events);
});

async function seedAdmin() {
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) return;
  const email = process.env.ADMIN_EMAIL.toLowerCase();
  const existing = await User.findOne({ email });
  if (!existing) {
    await User.create({ name: 'SecureGate Administrator', email, passwordHash: await bcrypt.hash(process.env.ADMIN_PASSWORD, 12), role: 'admin', isVerified: true });
    console.log(`Seeded administrator ${email}`);
  }
}

const port = Number(process.env.PORT || 5000);
mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/securegate')
  .then(async () => { await seedAdmin(); app.listen(port, () => console.log(`SecureGate API listening on port ${port}`)); })
  .catch((error) => { console.error('MongoDB connection failed:', error.message); process.exit(1); });
