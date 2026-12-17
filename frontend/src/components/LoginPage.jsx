import React, { useEffect, useRef, useState } from 'react';
import axios from 'axios';
import { ArrowLeft, Eye, EyeOff, Loader2 } from 'lucide-react';
import logoUrl from '../assets/landing/logo.webp';
import { API_URL } from '../config';
import './LoginPage.css';

const GOOGLE_CLIENT_ID =
  '935815727495-8a34omegvgel2s6q99u7kn6t4j2a4o0k.apps.googleusercontent.com';

export default function LoginPage({
  onLogin,
  onBack,
  initialMode = 'login',
  onModeChange
}) {
  const [mode, setMode] = useState(initialMode === 'register' ? 'register' : 'login');
  const [form, setForm] = useState({
    username: '',
    password: '',
    email: '',
    company_name: '',
    full_name: ''
  });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [gsiReady, setGsiReady] = useState(false);
  const gsiInitializedRef = useRef(false);
  const isRegister = mode === 'register';

  useEffect(() => {
    setMode(initialMode === 'register' ? 'register' : 'login');
    setError('');
  }, [initialMode]);

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setError('');
    if (onModeChange) {
      onModeChange(nextMode);
    }
  };

  const handleGoogleCallback = async (response) => {
    if (!response || !response.credential) return;
    setLoading(true);
    setError('');
    try {
      const res = await axios.post(`${API_URL}/auth/google`, {
        credential: response.credential
      });
      const data = res.data.data;
      localStorage.setItem('token', data.token);
      if (data.refresh_token) localStorage.setItem('refresh_token', data.refresh_token);
      localStorage.setItem('user', JSON.stringify(data.user));
      onLogin(data.user, data.token);
    } catch (err) {
      setError(
        err.response?.data?.detail || 'Google sign-in failed. Please try again.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let checkInterval = null;

    const renderGoogleBtn = () => {
      if (!window.google?.accounts?.id) return;
      try {
        if (!gsiInitializedRef.current) {
          window.google.accounts.id.initialize({
            client_id: GOOGLE_CLIENT_ID,
            callback: handleGoogleCallback,
            auto_select: false
          });
          gsiInitializedRef.current = true;
        }
        const btnContainer = document.getElementById('google-btn-container');
        if (btnContainer) {
          btnContainer.innerHTML = '';
          window.google.accounts.id.renderButton(btnContainer, {
            theme: 'outline',
            size: 'large',
            width: Math.min(344, Math.max(240, btnContainer.clientWidth || 344)),
            text: isRegister ? 'signup_with' : 'signin_with',
            shape: 'rectangular',
            logo_alignment: 'left'
          });
          setGsiReady(true);
        }
      } catch (err) {
        console.warn('Google Sign-In render warning:', err);
      }
    };

    if (window.google?.accounts?.id) {
      renderGoogleBtn();
    } else {
      if (!document.querySelector('script[src="https://accounts.google.com/gsi/client"]')) {
        const script = document.createElement('script');
        script.src = 'https://accounts.google.com/gsi/client';
        script.async = true;
        script.defer = true;
        script.onload = () => renderGoogleBtn();
        document.head.appendChild(script);
      }
      checkInterval = setInterval(() => {
        if (window.google?.accounts?.id) {
          clearInterval(checkInterval);
          renderGoogleBtn();
        }
      }, 300);
    }

    return () => {
      if (checkInterval) clearInterval(checkInterval);
    };
  }, [isRegister]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      if (isRegister) {
        const companyName = form.company_name.trim();
        const email = form.email.trim();
        const cleanName = form.full_name.trim() || `${companyName} Admin`;
        const username = form.username.trim() || email.split('@')[0];

        const res = await axios.post(`${API_URL}/auth/register-company`, {
          company_name: companyName,
          admin_name: cleanName,
          email,
          password: form.password,
          username
        });
        const data = res.data.data;
        localStorage.setItem('token', data.token);
        if (data.refresh_token) localStorage.setItem('refresh_token', data.refresh_token);
        localStorage.setItem('user', JSON.stringify(data.user));
        localStorage.setItem('first_time_setup', 'true');
        onLogin(data.user, data.token);
      } else {
        const res = await axios.post(`${API_URL}/auth/login`, {
          username: form.username.trim(),
          password: form.password
        });
        const data = res.data.data;
        localStorage.setItem('token', data.token);
        if (data.refresh_token) localStorage.setItem('refresh_token', data.refresh_token);
        localStorage.setItem('user', JSON.stringify(data.user));
        onLogin(data.user, data.token);
      }
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          (isRegister
            ? 'Could not create your account. Please check your details.'
            : 'Invalid username or password.')
      );
    } finally {
      setLoading(false);
    }
  };

  const handleDemoLogin = async () => {
    setDemoLoading(true);
    setError('');
    try {
      const res = await axios.post(`${API_URL}/auth/login`, {
        username: 'demo',
        password: 'demo123'
      });
      const data = res.data.data;
      localStorage.setItem('token', data.token);
      if (data.refresh_token) localStorage.setItem('refresh_token', data.refresh_token);
      localStorage.setItem('user', JSON.stringify(data.user));
      onLogin(data.user, data.token);
    } catch (err) {
      setError(err.response?.data?.detail || 'Unable to open demo workspace.');
    } finally {
      setDemoLoading(false);
    }
  };

  return (
    <div className="auth-page">
      <header className="auth-topbar">
        {onBack ? (
          <button type="button" className="auth-back-btn" onClick={onBack}>
            <ArrowLeft size={16} />
            <span>Home</span>
          </button>
        ) : (
          <span />
        )}
      </header>

      <main className="auth-main">
        <div className="auth-brand">
          <img src={logoUrl} alt="RAM Antivirus" width="36" height="24" />
          <span>RAM Antivirus</span>
        </div>

        <section className="auth-card" aria-label={isRegister ? 'Create Account' : 'Sign In'}>
          <div className="auth-tabs" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={!isRegister}
              className={`auth-tab ${!isRegister ? 'is-active' : ''}`}
              onClick={() => switchMode('login')}
            >
              Sign In
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={isRegister}
              className={`auth-tab ${isRegister ? 'is-active' : ''}`}
              onClick={() => switchMode('register')}
            >
              Create Account
            </button>
          </div>

          <h1 className="auth-title">{isRegister ? 'Create account' : 'Sign in'}</h1>

          <div className={`auth-google-wrap ${gsiReady ? 'is-ready' : ''}`}>
            <div id="google-btn-container" className="auth-google-btn" />
          </div>

          {gsiReady && (
            <div className="auth-divider">
              <span>or</span>
            </div>
          )}

          {error && (
            <div className="auth-error" role="alert">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="auth-form">
            {isRegister ? (
              <>
                <div className="auth-field">
                  <label htmlFor="auth-company">Organization</label>
                  <input
                    id="auth-company"
                    type="text"
                    required
                    placeholder="Company name"
                    value={form.company_name}
                    onChange={(e) => setForm((f) => ({ ...f, company_name: e.target.value }))}
                  />
                </div>

                <div className="auth-field">
                  <label htmlFor="auth-fullname">Full name</label>
                  <input
                    id="auth-fullname"
                    type="text"
                    required
                    placeholder="Your name"
                    value={form.full_name}
                    onChange={(e) => setForm((f) => ({ ...f, full_name: e.target.value }))}
                  />
                </div>

                <div className="auth-field">
                  <label htmlFor="auth-email">Work email</label>
                  <input
                    id="auth-email"
                    type="email"
                    required
                    autoComplete="email"
                    placeholder="you@company.com"
                    value={form.email}
                    onChange={(e) => setForm((f) => ({ ...f, email: e.target.value }))}
                  />
                </div>
              </>
            ) : (
              <div className="auth-field">
                <label htmlFor="auth-username">Username or email</label>
                <input
                  id="auth-username"
                  type="text"
                  required
                  autoComplete="username"
                  placeholder="Enter username"
                  value={form.username}
                  onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
                />
              </div>
            )}

            <div className="auth-field">
              <label htmlFor="auth-password">Password</label>
              <div className="auth-password-wrap">
                <input
                  id="auth-password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={isRegister ? 6 : 1}
                  autoComplete={isRegister ? 'new-password' : 'current-password'}
                  placeholder="••••••••"
                  value={form.password}
                  onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                />
                <button
                  type="button"
                  className="auth-eye-btn"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPassword((v) => !v)}
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            <button type="submit" className="auth-submit-btn" disabled={loading || demoLoading}>
              {loading ? (
                <>
                  <Loader2 size={16} className="auth-spin" />
                  <span>{isRegister ? 'Creating...' : 'Signing in...'}</span>
                </>
              ) : (
                <span>{isRegister ? 'Create Account' : 'Sign In'}</span>
              )}
            </button>
          </form>

          {!isRegister && (
            <button
              type="button"
              className="auth-demo-btn"
              onClick={handleDemoLogin}
              disabled={loading || demoLoading}
            >
              {demoLoading ? 'Opening demo...' : 'Continue with demo workspace'}
            </button>
          )}
        </section>
      </main>

      <footer className="auth-footer">
        &copy; {new Date().getFullYear()} RAM Antivirus
      </footer>
    </div>
  );
}
