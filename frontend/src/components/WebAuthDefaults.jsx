import { useCallback, useEffect, useState } from 'react';

import { api } from '../api/client.js';
import MailboxConnections from './MailboxConnections.jsx';

const EMAIL = 'hunts@pah.surpriseme.icu';
const inputStyle = {
  width: '100%',
  minWidth: 0,
  height: 36,
  padding: '0 10px',
  border: '1px solid var(--border)',
  borderRadius: 7,
  background: 'var(--surface)',
  color: 'var(--text)',
  font: 'inherit',
  fontSize: 12,
};

export default function WebAuthDefaults() {
  const [identities, setIdentities] = useState([]);
  const [mailboxes, setMailboxes] = useState([]);
  const [identityId, setIdentityId] = useState('');
  const [mailboxConnectionId, setMailboxConnectionId] = useState('');
  const [identityDraft, setIdentityDraft] = useState({
    label: 'pah-hunts',
    username: '',
    email: EMAIL,
    password: '',
    totpSecret: '',
    loginUrl: '',
  });
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const refresh = useCallback(async () => {
    const [identityResult, mailboxResult] = await Promise.all([api.authIdentities(), api.mailboxConnections()]);
    const nextIdentities = identityResult.identities || [];
    const nextMailboxes = mailboxResult.mailboxes || [];
    setIdentities(nextIdentities);
    setMailboxes(nextMailboxes);
    setIdentityId(identityResult.defaultWebAuth?.identityId || '');
    setMailboxConnectionId(identityResult.defaultWebAuth?.mailboxConnectionId || '');
  }, []);

  useEffect(() => {
    refresh().catch((nextError) => setError(nextError.message || 'Could not load saved web identities.'));
  }, [refresh]);

  const onMailboxesChange = useCallback(
    (nextMailboxes) => {
      setMailboxes(nextMailboxes);
      if (!mailboxConnectionId) {
        const matching = nextMailboxes.find(
          (mailbox) => mailbox.status === 'ready' && mailbox.address.toLowerCase() === identityDraft.email.toLowerCase()
        );
        if (matching) setMailboxConnectionId(matching.id);
      }
    },
    [identityDraft.email, mailboxConnectionId]
  );

  const createIdentity = async (event) => {
    event.preventDefault();
    setBusy('identity');
    setError('');
    setNotice('');
    try {
      const result = await api.createAuthIdentity(identityDraft);
      setIdentities((current) => [...current, result.identity].sort((a, b) => a.label.localeCompare(b.label)));
      setIdentityId(result.identity.id);
      setIdentityDraft((current) => ({ ...current, password: '', totpSecret: '' }));
      setNotice(
        'Test identity saved securely. Select a mailbox below if this account uses email codes or magic links.'
      );
    } catch (nextError) {
      setError(nextError.message || 'Could not save the test identity.');
    } finally {
      setBusy('');
    }
  };

  const saveDefault = async () => {
    if (!identityId || busy) return;
    setBusy('save');
    setError('');
    setNotice('');
    try {
      const result = await api.setDefaultAuthIdentity({
        identityId,
        mailboxConnectionId: mailboxConnectionId || null,
      });
      setIdentityId(result.defaultWebAuth?.identityId || identityId);
      setMailboxConnectionId(result.defaultWebAuth?.mailboxConnectionId || '');
      setNotice('Saved. This identity will be attached automatically to every new live web scan.');
    } catch (nextError) {
      setError(nextError.message || 'Could not save the default web identity.');
    } finally {
      setBusy('');
    }
  };

  const clearDefault = async () => {
    setBusy('clear');
    setError('');
    setNotice('');
    try {
      await api.clearDefaultAuthIdentity();
      setIdentityId('');
      setMailboxConnectionId('');
      setNotice('Automatic web identity disabled for future scans.');
    } catch (nextError) {
      setError(nextError.message || 'Could not clear the default web identity.');
    } finally {
      setBusy('');
    }
  };

  const field = (key, label, placeholder, type = 'text') => (
    <label key={key} style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
      {label}
      <input
        aria-label={label}
        type={type}
        autoComplete={type === 'password' ? 'new-password' : 'off'}
        value={identityDraft[key]}
        placeholder={placeholder}
        onChange={(event) => setIdentityDraft((current) => ({ ...current, [key]: event.target.value }))}
        style={{ ...inputStyle, marginTop: 4 }}
      />
    </label>
  );

  return (
    <section className="settings-section">
      <div className="settings-section-heading">
        <div>
          <h2>Default web test identity</h2>
          <p>
            Save the dedicated account once. The engine attaches it to every new URL or domain scan and keeps its
            credentials out of scan metadata.
          </p>
        </div>
        <div className="settings-actions">
          <button type="button" onClick={saveDefault} disabled={!identityId || Boolean(busy)} style={inputStyle}>
            {busy === 'save' ? 'Saving…' : 'Save default'}
          </button>
          <button type="button" onClick={clearDefault} disabled={!identityId || Boolean(busy)} style={inputStyle}>
            {busy === 'clear' ? 'Clearing…' : 'Disable default'}
          </button>
        </div>
      </div>

      {notice && <div className="settings-notice">{notice}</div>}
      {error && (
        <div className="settings-error" role="alert">
          {error}
        </div>
      )}

      <div className="settings-card" style={{ marginBottom: 12 }}>
        <div className="settings-card-topline">
          <h3>Saved browser identity</h3>
          <span className={`settings-badge ${identityId ? 'settings-badge-live' : 'settings-badge-muted'}`}>
            {identityId ? 'Selected' : 'Not configured'}
          </span>
        </div>
        {identities.length > 0 && (
          <label style={{ display: 'block', marginTop: 9, fontSize: 10.5, color: 'var(--text-3)' }}>
            Use saved identity
            <select
              value={identityId}
              onChange={(event) => setIdentityId(event.target.value)}
              style={{ ...inputStyle, marginTop: 4 }}
            >
              <option value="">Choose an identity</option>
              {identities.map((identity) => (
                <option key={identity.id} value={identity.id}>
                  {identity.label}
                </option>
              ))}
            </select>
          </label>
        )}
        <form onSubmit={createIdentity} style={{ marginTop: 10 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 8 }}>
            {field('label', 'Identity label', 'pah-hunts')}
            {field('username', 'Username · optional', 'test username')}
            {field('email', 'Email', 'hunts@pah.surpriseme.icu', 'email')}
            {field('password', 'Password · optional for email-code login', 'Test account password', 'password')}
            {field('totpSecret', 'TOTP seed · optional', 'Base32 authenticator seed', 'password')}
            {field('loginUrl', 'Login URL · optional', 'https://target.example/login', 'url')}
          </div>
          <button
            type="submit"
            disabled={Boolean(busy)}
            style={{ ...inputStyle, width: 'auto', marginTop: 8, cursor: busy ? 'wait' : 'pointer' }}
          >
            {busy === 'identity' ? 'Saving identity…' : 'Save identity securely'}
          </button>
        </form>
      </div>

      <div className="settings-card">
        <div className="settings-card-topline">
          <h3>Email codes and magic links</h3>
          <span className="settings-badge settings-badge-muted">Optional</span>
        </div>
        <label style={{ display: 'block', marginTop: 9, fontSize: 10.5, color: 'var(--text-3)' }}>
          Mailbox used by every new scan
          <select
            value={mailboxConnectionId}
            onChange={(event) => setMailboxConnectionId(event.target.value)}
            style={{ ...inputStyle, marginTop: 4 }}
          >
            <option value="">No mailbox selected</option>
            {mailboxes.map((mailbox) => (
              <option key={mailbox.id} value={mailbox.id}>
                {mailbox.label} · {mailbox.address} · {mailbox.status}
              </option>
            ))}
          </select>
        </label>
        <MailboxConnections
          mailboxes={mailboxes}
          onChange={onMailboxesChange}
          compact
          defaults={{ label: 'pah-hunts', address: EMAIL, host: 'imap.ionos.com', username: EMAIL }}
        />
      </div>
    </section>
  );
}
