import React, { useEffect, useState } from 'react';
import { api } from '../api/client';

interface LoginPageProps {
  onLoginSuccess: (user: any) => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({ onLoginSuccess }) => {
  const [username, setUsername] = useState('');
  const [fullName, setFullName] = useState('Security Administrator');
  const [password, setPassword] = useState('');
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [bootstrapRequired, setBootstrapRequired] = useState(false);
  const [bootstrapTokenRequired, setBootstrapTokenRequired] = useState(true);
  const [checkingInit, setCheckingInit] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .authStatus()
      .then((res) => {
        setBootstrapRequired(Boolean(res?.bootstrap_required));
        setBootstrapTokenRequired(Boolean(res?.bootstrap_token_required ?? true));
      })
      .catch(() => {
        setBootstrapRequired(false);
      })
      .finally(() => setCheckingInit(false));
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      const res = bootstrapRequired
        ? await api.bootstrapAdmin({
            username,
            name: fullName,
            password,
            ...(bootstrapToken ? { bootstrap_token: bootstrapToken } : {}),
          })
        : await api.login({ username, password });

      if (res && res.access_token) {
        localStorage.setItem('sentinel_auth_token', res.access_token);
        localStorage.setItem('sentinel_user', JSON.stringify(res.user));
        onLoginSuccess(res.user);
      } else {
        throw new Error('Authentication token not received.');
      }
    } catch (err: any) {
      setError(err.message || 'Authentication failed. Please check your credentials.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex flex-col justify-center items-center px-4 sm:px-6 lg:px-8 relative overflow-hidden text-slate-100 font-sans">
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-blue-900/20 via-slate-950/80 to-slate-950 pointer-events-none" />
      <div className="absolute -top-40 -right-40 w-96 h-96 bg-indigo-500/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute -bottom-40 -left-40 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />

      <div className="relative z-10 w-full max-w-md">
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-gradient-to-tr from-blue-600 to-cyan-500 p-0.5 shadow-xl shadow-blue-500/20 mb-4">
            <div className="w-full h-full bg-slate-950 rounded-[14px] flex items-center justify-center text-3xl">
              🛡️
            </div>
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center justify-center gap-2">
            Supply-Chain Sentinel
            <span className="text-xs font-semibold px-2 py-0.5 rounded-full bg-blue-500/20 text-blue-300 border border-blue-500/30">
              v1.6.0
            </span>
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Software Supply-Chain Security Platform
          </p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 sm:p-8 backdrop-blur-xl shadow-2xl shadow-black/60">
          <div className="flex items-center justify-between pb-4 border-b border-slate-800 mb-6">
            <h2 className="text-base font-semibold text-slate-200 flex items-center gap-2">
              <span>🔐</span> {bootstrapRequired ? 'Initial Admin Setup' : 'Terminal Authentication'}
            </h2>
            <span className="text-xs text-emerald-400 flex items-center gap-1.5 font-medium">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping" />
              Argon2id Protected
            </span>
          </div>

          {bootstrapRequired && (
            <div className="mb-5 p-3.5 rounded-xl bg-blue-950/50 border border-blue-700/60 text-blue-200 text-xs leading-relaxed">
              No accounts exist yet. Create the initial administrator account (minimum 12 characters with upper, lower, and numeric characters).
            </div>
          )}

          {error && (
            <div className="mb-5 p-3.5 rounded-xl bg-red-950/60 border border-red-800/80 text-red-200 text-xs flex items-start gap-2.5">
              <span className="text-base shrink-0">⚠️</span>
              <div className="flex-1 font-medium">{error}</div>
            </div>
          )}

          {checkingInit ? (
            <div className="py-8 flex justify-center">
              <div className="w-6 h-6 border-2 border-blue-400 border-t-transparent rounded-full animate-spin" />
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              {bootstrapRequired && (
                <div>
                  <label htmlFor="bootstrap-name" className="block text-xs font-medium text-slate-300 mb-1.5">
                    Administrator Name
                  </label>
                  <input
                    id="bootstrap-name"
                    name="name"
                    type="text"
                    required
                    autoComplete="name"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Security Administrator"
                    className="w-full px-3 py-2.5 bg-slate-950/60 border border-slate-800 rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all"
                  />
                </div>
              )}

              {bootstrapRequired && bootstrapTokenRequired && (
                <div>
                  <label htmlFor="bootstrap-token" className="block text-xs font-medium text-slate-300 mb-1.5">
                    One-Time Setup Token
                  </label>
                  <input
                    id="bootstrap-token"
                    name="bootstrap_token"
                    type="password"
                    required
                    value={bootstrapToken}
                    onChange={(e) => setBootstrapToken(e.target.value)}
                    placeholder="Provisioned SCS_BOOTSTRAP_TOKEN"
                    className="w-full px-3 py-2.5 bg-slate-950/60 border border-slate-800 rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all"
                  />
                </div>
              )}

              <div>
                <label htmlFor="login-username" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Work Email or Username
                </label>
                <div className="relative">
                  <span className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500 text-sm">
                    👤
                  </span>
                  <input
                    id="login-username"
                    name="username"
                    type="text"
                    required
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="name@organization.com"
                    className="w-full pl-9 pr-3 py-2.5 bg-slate-950/60 border border-slate-800 rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label htmlFor="login-password" className="block text-xs font-medium text-slate-300">
                    Password
                  </label>
                  {bootstrapRequired && (
                    <span className="text-[11px] text-slate-400">
                      12+ chars, A-Z, a-z, 0-9
                    </span>
                  )}
                </div>
                <div className="relative">
                  <span className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500 text-sm">
                    🔑
                  </span>
                  <input
                    id="login-password"
                    name="password"
                    type="password"
                    required
                    autoComplete={bootstrapRequired ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full pl-9 pr-3 py-2.5 bg-slate-950/60 border border-slate-800 rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full mt-2 flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white font-medium text-sm transition-all shadow-lg shadow-blue-600/25 active:scale-[0.99] disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
              >
                {loading ? (
                  <>
                    <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    {bootstrapRequired ? 'Creating Admin...' : 'Authenticating...'}
                  </>
                ) : (
                  <>
                    <span>{bootstrapRequired ? 'Create Admin Account' : 'Sign In to Terminal'}</span>
                    <span>➔</span>
                  </>
                )}
              </button>
            </form>
          )}
        </div>

        <div className="mt-6 text-center text-xs text-slate-500 space-y-1">
          {!bootstrapRequired && (
            <p className="text-slate-400">
              Need an account? Ask your organization administrator to invite you.
            </p>
          )}
          <p>Fail-Closed Authorization • Deterministic Audit Trail</p>
        </div>
      </div>
    </div>
  );
};
