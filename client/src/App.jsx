import { useEffect, useState } from 'react';
import { Link, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import {
  Activity, AlertTriangle, ArrowRight, BarChart3, Bell, CheckCircle2, ChevronRight,
  Eye, EyeOff, Fingerprint, KeyRound, LayoutDashboard, LockKeyhole, LogOut, Menu,
  Monitor, Shield, ShieldCheck, UserCog, Users, X
} from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from './api';

function Brand({ compact = false }) {
  return <Link className="brand" to="/">
    <span className="brand-mark"><ShieldCheck size={compact ? 20 : 24} /></span>
    {!compact && <span>Secure<span>Gate</span></span>}
  </Link>;
}

function Landing() {
  return <div className="landing">
    <nav className="nav"><Brand /><div className="nav-links"><a href="#features">Features</a><a href="#how">How it works</a><a href="#security">Security</a></div><div className="nav-actions"><Link className="text-link" to="/login">Sign in</Link><Link className="btn btn-primary" to="/register">Get protected <ArrowRight size={17}/></Link></div></nav>
    <main>
      <section className="hero">
        <div className="hero-copy"><div className="eyebrow"><ShieldCheck size={15}/> Security-first identity platform</div><h1>One account.<br/><span>Every layer protected.</span></h1><p>SecureGate combines strong authentication, encrypted sessions and real-time account monitoring in one beautifully simple experience.</p><div className="hero-actions"><Link className="btn btn-primary btn-large" to="/register">Create secure account <ArrowRight size={18}/></Link><a className="btn btn-ghost btn-large" href="#features">Explore features</a></div><div className="trust-row"><span><CheckCircle2/> 256-bit encrypted</span><span><CheckCircle2/> Session protection</span></div></div>
        <div className="hero-visual"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="visual-card shield-card"><span className="icon-box"><Fingerprint size={38}/></span><div><b>Identity verified</b><small>All protections active</small></div><span className="status-dot"/></div><div className="visual-card score-card"><span>Security score</span><strong>92</strong><div className="score-ring"/></div><div className="visual-card activity-card"><Activity size={18}/><div><b>New login detected</b><small>Trusted device · Just now</small></div></div><div className="shield-core"><ShieldCheck size={82}/></div></div>
      </section>
      <section className="feature-strip" id="features"><Feature icon={<KeyRound/>} title="Adaptive authentication" text="Strong passwords, OTP verification and account lockout."/><Feature icon={<Monitor/>} title="Session intelligence" text="Review devices and revoke access from anywhere."/><Feature icon={<Activity/>} title="Security monitoring" text="Live events turn unusual activity into useful alerts."/></section>
      <section className="how-section" id="how"><div><div className="eyebrow">How SecureGate works</div><h2>Protection that stays ahead.</h2></div><div className="steps"><Step n="01" title="Verify your identity" text="Register and confirm your email with a secure OTP."/><Step n="02" title="Sign in securely" text="Receive short-lived credentials and a protected session."/><Step n="03" title="Stay in control" text="Review login history and revoke devices in real time."/></div></section>
    </main>
    <footer id="security"><Brand/><p>Intelligent account security for a safer digital world.</p><span>© 2026 SecureGate</span></footer>
  </div>;
}

function Feature({ icon, title, text }) { return <article className="feature"><span>{icon}</span><div><h3>{title}</h3><p>{text}</p></div></article>; }
function Step({ n, title, text }) { return <article className="step"><span>{n}</span><h3>{title}</h3><p>{text}</p></article>; }

function AuthPage({ mode }) {
  const navigate = useNavigate();
  const register = mode === 'register';
  const forgot = mode === 'forgot';
  const reset = mode === 'reset';
  const [form, setForm] = useState({ name: '', email: '', password: '', confirm: '', otp: '', terms: false, remember: false });
  const [show, setShow] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const update = e => setForm(v => ({ ...v, [e.target.name]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }));
  const submit = async e => {
    e.preventDefault(); setBusy(true); setError(''); setMessage('');
    try {
      if (register) {
        if (form.password !== form.confirm) throw new Error('Passwords do not match');
        await api.post('/auth/register', { name: form.name, email: form.email, password: form.password, terms: form.terms });
        setMessage('Account created. Enter the code sent to your email.');
        navigate('/verify', { state: { email: form.email } });
      } else if (forgot) {
        await api.post('/auth/forgot', { email: form.email }); setMessage('If the account exists, a reset code has been sent.');
      } else if (reset) {
        await api.post('/auth/reset-password', { email: form.email, otp: form.otp, password: form.password });
        setMessage('Password reset successfully.'); navigate('/login');
      } else {
        const { data } = await api.post('/auth/login', { email: form.email, password: form.password, remember: form.remember });
        navigate(data.user.role === 'admin' ? '/admin' : '/dashboard');
      }
    } catch (e) { setError(e.response?.data?.message || e.message || 'Something went wrong'); }
    finally { setBusy(false); }
  };
  const title = register ? 'Create your account' : forgot ? 'Recover your account' : reset ? 'Set a new password' : 'Welcome back';
  return <div className="auth-shell"><div className="auth-art"><Brand/><div className="auth-art-content"><div className="art-shield"><ShieldCheck size={64}/></div><h2>Security should feel effortless.</h2><p>Stay protected with a platform built around every account layer.</p><div className="auth-points"><span><CheckCircle2/> End-to-end account protection</span><span><CheckCircle2/> Complete session control</span></div></div></div>
    <div className="auth-panel"><div className="auth-mobile-brand"><Brand/></div><Link className="close-auth" to="/"><X size={20}/></Link><form className="auth-form" onSubmit={submit}><div className="eyebrow">SecureGate account</div><h1>{title}</h1><p className="auth-subtitle">{register ? 'Start protecting your digital identity.' : 'Enter your details to continue securely.'}</p>{error && <div className="notice error"><AlertTriangle size={16}/>{error}</div>}{message && <div className="notice success"><CheckCircle2 size={16}/>{message}</div>}
      {register && <label>Full name<input name="name" placeholder="Alex Morgan" value={form.name} onChange={update} required/></label>}
      {(register || forgot || reset || mode === 'login') && <label>Email address<input name="email" type="email" placeholder="you@example.com" value={form.email} onChange={update} required/></label>}
      {(reset || mode === 'login') && <label>Password<div className="password-input"><input name="password" type={show ? 'text' : 'password'} placeholder="••••••••" value={form.password} onChange={update} required/><button type="button" onClick={() => setShow(!show)}>{show ? <EyeOff/> : <Eye/>}</button></div></label>}
      {register && <><label>Password<div className="password-input"><input name="password" type={show ? 'text' : 'password'} placeholder="At least 10 characters" value={form.password} onChange={update} required/><button type="button" onClick={() => setShow(!show)}>{show ? <EyeOff/> : <Eye/>}</button></div></label><label>Confirm password<input name="confirm" type="password" placeholder="Repeat password" value={form.confirm} onChange={update} required/></label><label className="check"><input name="terms" type="checkbox" checked={form.terms} onChange={update} required/><span>I agree to the Terms and Privacy Policy</span></label></>}
      {reset && <label>Verification code<input name="otp" inputMode="numeric" maxLength="6" placeholder="6-digit code" value={form.otp} onChange={update} required/></label>}
      {mode === 'login' && <div className="form-row"><label className="check"><input name="remember" type="checkbox" checked={form.remember} onChange={update}/><span>Remember me</span></label><Link to="/forgot">Forgot password?</Link></div>}
      {forgot && reset === false && <><button className="btn btn-primary auth-submit" disabled={busy}>{busy ? 'Please wait…' : 'Send reset code'}<ArrowRight size={18}/></button><Link className="back-link" to="/reset">Already have a code?</Link></>}
      {mode !== 'forgot' && reset === false && <button className="btn btn-primary auth-submit" disabled={busy}>{busy ? 'Please wait…' : register ? 'Create account' : 'Sign in securely'}<ArrowRight size={18}/></button>}
      {reset && <button className="btn btn-primary auth-submit" disabled={busy}>{busy ? 'Please wait…' : 'Reset password'}<ArrowRight size={18}/></button>}
      {mode === 'login' && <p className="switch-auth">New to SecureGate? <Link to="/register">Create an account</Link></p>}
      {register && <p className="switch-auth">Already have an account? <Link to="/login">Sign in</Link></p>}
    </form></div></div>;
}

function VerifyPage() {
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [otp, setOtp] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  useEffect(() => { const saved = window.history.state?.usr?.email; if (saved) setEmail(saved); }, []);
  const submit = async e => { e.preventEvent?.(); e.preventDefault(); setError(''); try { await api.post('/auth/verify', { email, otp }); setMessage('Email verified successfully'); setTimeout(() => navigate('/login'), 700); } catch (e) { setError(e.response?.data?.message || 'Verification failed'); } };
  const resend = async () => { try { await api.post('/auth/send-verification', { email }); setMessage('A new code has been sent'); } catch (e) { setError(e.response?.data?.message || 'Unable to resend'); } };
  return <div className="verify-shell"><form className="verify-card" onSubmit={submit}><Brand/><div className="verify-icon"><KeyRound/></div><h1>Verify your email</h1><p>Enter the 6-digit code and the email address used to register.</p>{error && <div className="notice error">{error}</div>}{message && <div className="notice success">{message}</div>}<input type="email" placeholder="Email address" value={email} onChange={e => setEmail(e.target.value)} required/><input className="otp-input" maxLength="6" inputMode="numeric" placeholder="000000" value={otp} onChange={e => setOtp(e.target.value.replace(/\D/g,''))} required/><button className="btn btn-primary auth-submit">Verify account</button><button type="button" className="text-button" onClick={resend}>Resend code</button></form></div>;
}

function Shell({ children, admin = false }) {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const logout = async () => { await api.post('/auth/logout').catch(() => {}); navigate('/login'); };
  const items = admin
    ? [{ id: 'Overview', icon: LayoutDashboard, to: '/admin' }, { id: 'Users', icon: Users, to: '/admin/users' }, { id: 'Security events', icon: Activity, to: '/admin/events' }]
    : [{ id: 'Overview', icon: LayoutDashboard, to: '/dashboard' }, { id: 'Profile', icon: UserCog, to: '/dashboard/profile' }, { id: 'Login activity', icon: Activity, to: '/dashboard/activity' }, { id: 'Sessions', icon: Monitor, to: '/dashboard/sessions' }, { id: 'Password', icon: KeyRound, to: '/dashboard/password' }];
  return <div className={`dashboard-shell ${open ? 'menu-open' : ''}`}><aside className="sidebar"><div className="sidebar-brand"><Brand/><button className="menu-close" onClick={() => setOpen(false)}><X/></button></div><nav>{items.map(({ id, icon: Icon, to }) => <Link key={id} to={to} className={location.pathname === to ? 'active' : ''}><Icon size={19}/><span>{id}</span></Link>)}</nav><button className="logout" onClick={logout}><LogOut size={18}/> Sign out</button></aside><div className="dashboard-main"><header className="topbar"><button className="menu-button" onClick={() => setOpen(true)}><Menu/></button><div className="topbar-search"><ShieldCheck size={18}/><span>{admin ? 'Admin security console' : 'Account security console'}</span></div><div className="topbar-actions"><button><Bell size={19}/><i/></button><div className="avatar">{admin ? 'A' : 'U'}</div></div></header><div className="dashboard-content">{children}</div></div></div>;
}

function UserDashboard() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => { api.get('/me').then(r => setData(r.data)).catch(e => setError(e.response?.data?.message || 'Unable to load dashboard')); }, []);
  if (error) return <div className="empty-state"><AlertTriangle/><h2>{error}</h2><Link className="btn btn-primary" to="/login">Sign in again</Link></div>;
  if (!data) return <div className="loading"><span/><p>Loading security overview…</p></div>;
  return <><div className="page-heading"><div><div className="eyebrow">Security overview</div><h1>Good to see you, {data.user.name.split(' ')[0]}.</h1></div><span className="live-status"><i/> All systems monitored</span></div>
    <section className="metric-grid"><Metric icon={<ShieldCheck/>} label="Security score" value={`${data.security.score}`} suffix="/100" tone="purple"/><Metric icon={<Monitor/>} label="Active sessions" value={data.activeSessions} suffix="devices" tone="blue"/><Metric icon={<CheckCircle2/>} label="Email status" value={data.user.isVerified ? 'Verified' : 'Pending'} tone="green"/><Metric icon={<Activity/>} label="Recent alerts" value={data.alerts.length} suffix="events" tone="rose"/></section>
    <section className="dashboard-grid"><div className="panel score-panel"><div className="panel-heading"><div><span>Account protection</span><h2>{data.security.level}</h2></div><ShieldCheck/></div><div className="score-display"><div className="score-circle" style={{ '--score': `${data.security.score * 3.6}deg` }}><strong>{data.security.score}</strong><small>score</small></div><div className="score-copy"><h3>{data.security.score >= 80 ? 'Excellent protection' : 'Improve protection'}</h3><p>{data.user.isVerified ? 'Email verification is active.' : 'Verify your email to improve protection.'}</p><Link to="/dashboard/profile">View recommendations <ChevronRight size={16}/></Link></div></div></div>
    <div className="panel activity-panel"><div className="panel-heading"><div><span>Recent activity</span><h2>Login events</h2></div><Link to="/dashboard/activity">View all</Link></div><div className="event-list">{data.loginEvents.slice(0,5).map((event,i) => <div className="event-row" key={i}><span className={event.success ? 'event-icon success' : 'event-icon failure'}>{event.success ? <CheckCircle2/> : <AlertTriangle/>}</span><div><b>{event.success ? 'Successful login' : 'Failed login attempt'}</b><small>{event.device?.slice(0,38) || 'Unknown device'} · {new Date(event.createdAt).toLocaleString()}</small></div></div>)}</div></div></section>
    <section className="recommendations"><div className="panel-heading"><div><span>Security checklist</span><h2>Recommended actions</h2></div></div><div className="recommendation-grid"><Recommendation done={data.user.isVerified} title="Verify email address" text="Protect account recovery and notifications."/><Recommendation done={data.activeSessions <= 3} title="Review active sessions" text="Remove devices you no longer recognize."/><Recommendation done={false} title="Use a strong password" text="Keep it unique and update it regularly."/></div></section></>;
}

function Metric({ icon, label, value, suffix, tone }) { return <article className={`metric ${tone}`}><span className="metric-icon">{icon}</span><div><small>{label}</small><strong>{value} {suffix && <em>{suffix}</em>}</strong></div></article>; }
function Recommendation({ done, title, text }) { return <article className={done ? 'recommendation done' : 'recommendation'}><span>{done ? <CheckCircle2/> : <LockKeyhole/>}</span><div><h3>{title}</h3><p>{text}</p></div></article>; }

function ProfilePage() {
  const [profile, setProfile] = useState(null);
  const [name, setName] = useState('');
  const [message, setMessage] = useState('');
  useEffect(() => { api.get('/me').then(r => { setProfile(r.data.user); setName(r.data.user.name); }); }, []);
  const save = async e => { e.preventDefault(); const r = await api.patch('/me/profile', { name }); setProfile(r.data.user); setMessage('Profile updated successfully'); };
  return <><div className="page-heading"><div><div className="eyebrow">Account</div><h1>My profile</h1></div></div><div className="profile-grid"><div className="panel profile-card"><div className="profile-avatar">{profile?.name?.charAt(0) || 'U'}</div><h2>{profile?.name}</h2><p>{profile?.email}</p><span className="role-badge">{profile?.role}</span></div><form className="panel form-panel" onSubmit={save}><h2>Personal information</h2>{message && <div className="notice success">{message}</div>}<label>Full name<input value={name} onChange={e => setName(e.target.value)} required/></label><label>Email address<input value={profile?.email || ''} disabled/></label><button className="btn btn-primary">Save changes</button></form></div></>;
}

function ActivityPage() {
  const [events, setEvents] = useState([]);
  useEffect(() => { api.get('/me').then(r => setEvents(r.data.loginEvents)); }, []);
  return <><div className="page-heading"><div><div className="eyebrow">Account</div><h1>Login activity</h1></div></div><div className="panel table-panel"><table><thead><tr><th>Event</th><th>Device</th><th>IP address</th><th>Time</th></tr></thead><tbody>{events.map((event,i)=><tr key={i}><td><span className={`status-pill ${event.success?'success':'failure'}`}>{event.success?'Successful':'Failed'}</span></td><td>{event.device || 'Unknown'}</td><td>{event.ip || '—'}</td><td>{new Date(event.createdAt).toLocaleString()}</td></tr>)}</tbody></table></div></>;
}


function SessionsPage() {
  const [sessions, setSessions] = useState([]);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      setLoading(true);
      setError("");
      const response = await api.get("/sessions");
      setSessions(Array.isArray(response.data) ? response.data : []);
    } catch (err) {
      setError(
        err.response?.data?.message || "Unable to load active sessions.",
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const revoke = async (id) => {
    try {
      setBusy(true);
      setError("");
      await api.delete(`/sessions/${id}`);
      setMessage("Session revoked successfully.");
      await load();
    } catch (err) {
      setError(err.response?.data?.message || "Unable to revoke session.");
    } finally {
      setBusy(false);
    }
  };

  const revokeOther = async () => {
    try {
      setBusy(true);
      setError("");
      await api.post("/sessions/revoke-other");
      setMessage("Other sessions revoked successfully.");
      await load();
    } catch (err) {
      setError(
        err.response?.data?.message || "Unable to revoke other sessions.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow">Security</div>
          <h1>Active sessions</h1>
          <p>Monitor devices currently connected to your account.</p>
        </div>
        <button
          className="btn btn-outline"
          onClick={revokeOther}
          disabled={busy || loading || sessions.length <= 1}
        >
          Revoke other sessions
        </button>
      </div>

      {message && <div className="notice success">{message}</div>}
      {error && <div className="notice error">{error}</div>}

      {loading ? (
        <div className="loading">
          <span />
          <p>Loading active sessions...</p>
        </div>
      ) : sessions.length === 0 ? (
        <div className="panel empty-state">
          <Monitor size={32} />
          <h2>No active sessions</h2>
          <p>There are no active devices to display.</p>
        </div>
      ) : (
        <div className="session-list">
          {sessions.map((session) => (
            <article className="panel session-card" key={session.id}>
              <span className="session-icon">
                <Monitor />
              </span>

              <div>
                <h3>{session.device || "Unknown device"}</h3>
                <p>
                  {session.ip || "Unknown IP"} · Active since{" "}
                  {new Date(session.createdAt).toLocaleString()}
                </p>
                <small>
                  Expires: {new Date(session.expiresAt).toLocaleString()}
                </small>
              </div>

              <button
                className="icon-button"
                onClick={() => revoke(session.id)}
                disabled={busy}
                title="Revoke session"
              >
                <LogOut />
              </button>
            </article>
          ))}
        </div>
      )}
    </>
  );
}


function PasswordPage() {
  const [form, setForm] = useState({ currentPassword: '', password: '', confirm: '' });
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const submit = async e => { e.preventDefault(); setError(''); if (form.password !== form.confirm) return setError('Passwords do not match'); try { await api.patch('/me/password', { currentPassword: form.currentPassword, password: form.password }); setMessage('Password changed. Please sign in again.'); } catch (e) { setError(e.response?.data?.message || 'Unable to change password'); } };
  return <><div className="page-heading"><div><div className="eyebrow">Security</div><h1>Change password</h1></div></div><form className="panel form-panel password-form" onSubmit={submit}>{error && <div className="notice error">{error}</div>}{message && <div className="notice success">{message}</div>}<label>Current password<input type="password" value={form.currentPassword} onChange={e=>setForm({...form,currentPassword:e.target.value})} required/></label><label>New password<input type="password" value={form.password} onChange={e=>setForm({...form,password:e.target.value})} required/></label><label>Confirm new password<input type="password" value={form.confirm} onChange={e=>setForm({...form,confirm:e.target.value})} required/></label><p className="field-help">Use at least 10 characters with uppercase, lowercase, number and symbol.</p><button className="btn btn-primary">Update password</button></form></>;
}

function AdminDashboard() {
  const [stats, setStats] = useState(null);
  useEffect(() => { api.get('/admin/stats').then(r => setStats(r.data)).catch(() => setStats(null)); }, []);
  if (!stats) return <div className="loading"><span/><p>Loading security analytics…</p></div>;
  return <><div className="page-heading"><div><div className="eyebrow">Administrator</div><h1>Security command center</h1></div><span className="live-status"><i/> Live database metrics</span></div>
    <section className="metric-grid admin-metrics"><Metric icon={<Users/>} label="Total users" value={stats.totalUsers} tone="purple"/><Metric icon={<CheckCircle2/>} label="Verified" value={stats.verifiedUsers} tone="green"/><Metric icon={<AlertTriangle/>} label="Locked accounts" value={stats.lockedUsers} tone="rose"/><Metric icon={<Monitor/>} label="Active sessions" value={stats.activeSessions} tone="blue"/><Metric icon={<Activity/>} label="Failed logins" value={stats.failedLogins} tone="rose"/></section>
    <section className="dashboard-grid"><div className="panel chart-panel"><div className="panel-heading"><div><span>Authentication</span><h2>Login activity</h2></div></div><div className="chart"><ResponsiveContainer width="100%" height="100%"><AreaChart data={stats.loginTrend}><defs><linearGradient id="success" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#583B75" stopOpacity={0.35}/><stop offset="95%" stopColor="#583B75" stopOpacity={0}/></linearGradient></defs><CartesianGrid strokeDasharray="3 3" vertical={false}/><XAxis dataKey="_id" hide/><YAxis/><Tooltip/><Area type="monotone" dataKey="success" stroke="#583B75" fill="url(#success)"/><Area type="monotone" dataKey="failed" stroke="#C77D78" fill="transparent"/></AreaChart></ResponsiveContainer></div></div>
    <div className="panel chart-panel"><div className="panel-heading"><div><span>Accounts</span><h2>Status distribution</h2></div></div><div className="status-distribution"><StatusBar label="Active" value={stats.activeUsers} total={stats.totalUsers}/><StatusBar label="Inactive" value={stats.inactiveUsers} total={stats.totalUsers}/><StatusBar label="Verified" value={stats.verifiedUsers} total={stats.totalUsers}/></div></div></section></>;
}

function StatusBar({ label, value, total }) { const pct = total ? Math.round(value / total * 100) : 0; return <div className="status-bar"><div><span>{label}</span><b>{value}</b></div><div className="bar"><i style={{ width: `${pct}%` }}/></div></div>; }

function AdminUsers() {
  const [users, setUsers] = useState([]);
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [message, setMessage] = useState('');
  const load = () => api.get('/admin/users', { params: { search, status } }).then(r => setUsers(r.data));
  useEffect(load, [status]);
  const update = async (id, body) => { await api.patch(`/admin/users/${id}`, body); setMessage('User account updated'); load(); };
  return <><div className="page-heading"><div><div className="eyebrow">Administration</div><h1>User management</h1></div></div><div className="filter-bar"><input placeholder="Search name or email…" value={search} onChange={e=>setSearch(e.target.value)} onKeyDown={e=>e.key==='Enter'&&load()}/><select value={status} onChange={e=>setStatus(e.target.value)}><option value="">All accounts</option><option value="active">Active</option><option value="inactive">Inactive</option><option value="verified">Verified</option><option value="unverified">Unverified</option></select></div>{message && <div className="notice success">{message}</div>}<div className="panel table-panel"><table><thead><tr><th>User</th><th>Role</th><th>Verification</th><th>Account</th><th>Actions</th></tr></thead><tbody>{users.map(u=><tr key={u.id}><td><b>{u.name}</b><small>{u.email}</small></td><td><span className="role-badge">{u.role}</span></td><td><span className={`status-pill ${u.isVerified?'success':'failure'}`}>{u.isVerified?'Verified':'Unverified'}</span></td><td><span className={`status-pill ${u.isActive?'success':'failure'}`}>{u.isActive?'Active':'Inactive'}</span></td><td><div className="table-actions"><button onClick={()=>update(u.id,{isActive:!u.isActive})}>{u.isActive?'Deactivate':'Activate'}</button><button onClick={()=>update(u.id,{role:u.role==='admin'?'user':'admin'})}>Make {u.role==='admin'?'user':'admin'}</button></div></td></tr>)}</tbody></table></div></>;
}

function AdminEvents() {
  const [events, setEvents] = useState([]);
  const [type, setType] = useState('');
  useEffect(() => { api.get('/admin/events', { params: { type } }).then(r => setEvents(r.data)); }, [type]);
  return <><div className="page-heading"><div><div className="eyebrow">Monitoring</div><h1>Security events</h1></div></div><div className="filter-bar"><select value={type} onChange={e=>setType(e.target.value)}><option value="">All event types</option><option value="login">Logins</option><option value="account_lock">Account locks</option><option value="password_reset">Password resets</option><option value="session_revocation">Session revocations</option><option value="otp_verification">OTP failures</option></select></div><div className="panel table-panel"><table><thead><tr><th>Event</th><th>User</th><th>Status</th><th>Time</th></tr></thead><tbody>{events.map(e=><tr key={e._id}><td><b>{e.message}</b><small>{e.type}</small></td><td>{e.user?.email || '—'}</td><td><span className={`status-pill ${e.status}`}>{e.status}</span></td><td>{new Date(e.createdAt).toLocaleString()}</td></tr>)}</tbody></table></div></>;
}

function Protected({ admin = false, children }) {
  const [state, setState] = useState({ loading: true, allowed: false });
  useEffect(() => { api.get('/me').then(r => setState({ loading: false, allowed: !admin || r.data.user.role === 'admin' })).catch(() => setState({ loading: false, allowed: false })); }, [admin]);
  if (state.loading) return <div className="loading full"><span/><p>Checking secure session…</p></div>;
  return state.allowed ? <Shell admin={admin}>{children}</Shell> : <Navigate to="/login" replace />;
}

export default function App() {
  return <Routes>
    <Route path="/" element={<Landing/>}/>
    <Route path="/login" element={<AuthPage mode="login"/>}/>
    <Route path="/register" element={<AuthPage mode="register"/>}/>
    <Route path="/forgot" element={<AuthPage mode="forgot"/>}/>
    <Route path="/reset" element={<AuthPage mode="reset"/>}/>
    <Route path="/verify" element={<VerifyPage/>}/>
    <Route path="/dashboard" element={<Protected><UserDashboard/></Protected>}/>
    <Route path="/dashboard/profile" element={<Protected><ProfilePage/></Protected>}/>
    <Route path="/dashboard/activity" element={<Protected><ActivityPage/></Protected>}/>
    <Route path="/dashboard/sessions" element={<Protected><SessionsPage/></Protected>}/>
    <Route path="/dashboard/password" element={<Protected><PasswordPage/></Protected>}/>
    <Route path="/admin" element={<Protected admin><AdminDashboard/></Protected>}/>
    <Route path="/admin/users" element={<Protected admin><AdminUsers/></Protected>}/>
    <Route path="/admin/events" element={<Protected admin><AdminEvents/></Protected>}/>
    <Route path="*" element={<Navigate to="/" replace/>}/>
  </Routes>;
}
