import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client.js';

const fieldStyle = {
  width: '100%',
  minWidth: 0,
  height: 34,
  padding: '0 9px',
  border: '1px solid var(--border)',
  borderRadius: 7,
  background: 'var(--surface)',
  color: 'var(--text)',
  font: 'inherit',
  fontSize: 12,
};

export default function MailboxConnections({ mailboxes = [], onChange, compact = false, defaults = {} }) {
  const [label, setLabel] = useState(defaults.label || 'test-mailbox');
  const [imap, setImap] = useState(() => ({
    address: defaults.address || '',
    host: defaults.host || '',
    port: '993',
    username: defaults.username || '',
    password: '',
    secure: true,
  }));
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    const result = await api.mailboxConnections();
    onChange(result.mailboxes || []);
  }, [onChange]);

  useEffect(() => {
    const onMessage = (event) => {
      if (event.origin !== window.location.origin || event.data?.type !== 'open-kritt-mailbox-connected') return;
      refresh().catch(() => {});
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [refresh]);

  const startOAuth = async (provider) => {
    setBusy(provider);
    setError('');
    const popup = window.open('about:blank', '_blank', 'popup,width=620,height=760');
    try {
      const result = await api.startMailboxOAuth(provider, label);
      if (popup) popup.location.href = result.authorizationUrl;
      else window.location.assign(result.authorizationUrl);
    } catch (nextError) {
      popup?.close();
      setError(nextError.message || 'Could not start mailbox authorization.');
    } finally {
      setBusy('');
    }
  };

  const connectImap = async (event) => {
    event.preventDefault();
    setBusy('imap');
    setError('');
    try {
      await api.addImapMailbox({ label, ...imap, port: Number(imap.port) });
      setImap({ address: '', host: '', port: '993', username: '', password: '', secure: true });
      await refresh();
    } catch (nextError) {
      setError(nextError.message || 'Could not connect the IMAP mailbox.');
    } finally {
      setBusy('');
    }
  };

  const check = async (mailbox) => {
    setBusy(mailbox.id);
    setError('');
    try {
      await api.checkMailbox(mailbox.id);
      await refresh();
    } catch (nextError) {
      setError(nextError.message || 'Mailbox health check failed.');
      await refresh().catch(() => {});
    } finally {
      setBusy('');
    }
  };

  const disconnect = async (mailbox) => {
    setBusy(mailbox.id);
    setError('');
    try {
      await api.disconnectMailbox(mailbox.id);
      await refresh();
    } catch (nextError) {
      setError(nextError.message || 'Could not disconnect this mailbox.');
    } finally {
      setBusy('');
    }
  };

  return (
    <div style={{ border: '1px solid var(--border)', borderRadius: 9, padding: compact ? 10 : 12, marginTop: 10 }}>
      <div style={{ fontSize: 12, fontWeight: 600 }}>Test mailbox connections</div>
      <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 3 }}>
        Read-only mailbox access is used only to retrieve OTPs and magic links. OAuth connections need client settings
        in the server environment.
      </div>
      <label style={{ display: 'block', marginTop: 9, fontSize: 11, color: 'var(--text-2)' }}>
        connection label
        <input
          value={label}
          onChange={(event) => setLabel(event.target.value)}
          style={{ ...fieldStyle, marginTop: 4 }}
        />
      </label>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7, marginTop: 8 }}>
        <button type="button" onClick={() => startOAuth('gmail')} disabled={Boolean(busy)} style={fieldStyle}>
          {busy === 'gmail' ? 'Opening…' : 'Connect Gmail'}
        </button>
        <button type="button" onClick={() => startOAuth('microsoft_graph')} disabled={Boolean(busy)} style={fieldStyle}>
          {busy === 'microsoft_graph' ? 'Opening…' : 'Connect Microsoft'}
        </button>
      </div>
      <form onSubmit={connectImap} style={{ marginTop: 10, paddingTop: 10, borderTop: '1px solid var(--border)' }}>
        <div style={{ fontSize: 11, color: 'var(--text-2)', marginBottom: 6 }}>Connect a dedicated IMAP mailbox</div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
          <input
            aria-label="Mailbox address"
            type="email"
            required
            placeholder="mailbox@example.com"
            value={imap.address}
            onChange={(event) => setImap({ ...imap, address: event.target.value })}
            style={fieldStyle}
          />
          <input
            aria-label="IMAP server"
            required
            placeholder="imap.example.com"
            value={imap.host}
            onChange={(event) => setImap({ ...imap, host: event.target.value })}
            style={fieldStyle}
          />
          <input
            aria-label="IMAP username"
            required
            placeholder="IMAP username"
            value={imap.username}
            onChange={(event) => setImap({ ...imap, username: event.target.value })}
            style={fieldStyle}
          />
          <input
            aria-label="IMAP password"
            required
            type="password"
            autoComplete="new-password"
            placeholder="App password"
            value={imap.password}
            onChange={(event) => setImap({ ...imap, password: event.target.value })}
            style={fieldStyle}
          />
          <input
            aria-label="IMAP port"
            type="number"
            min="1"
            max="65535"
            value={imap.port}
            onChange={(event) => setImap({ ...imap, port: event.target.value })}
            style={fieldStyle}
          />
          <button type="submit" disabled={Boolean(busy)} style={fieldStyle}>
            {busy === 'imap' ? 'Connecting…' : 'Connect IMAP'}
          </button>
        </div>
      </form>
      {error && (
        <div role="alert" style={{ marginTop: 8, color: 'var(--fail)', fontSize: 11 }}>
          {error}
        </div>
      )}
      {mailboxes.length > 0 && (
        <div style={{ display: 'grid', gap: 6, marginTop: 10 }}>
          {mailboxes.map((mailbox) => (
            <div
              key={mailbox.id}
              style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: 11 }}
            >
              <span style={{ fontWeight: 600 }}>{mailbox.label}</span>
              <span style={{ color: 'var(--text-3)' }}>
                {mailbox.provider} · {mailbox.address}
              </span>
              <span style={{ color: mailbox.status === 'ready' ? 'var(--run)' : 'var(--fail)' }}>{mailbox.status}</span>
              {mailbox.lastError && <span style={{ color: 'var(--fail)' }}>{mailbox.lastError}</span>}
              <button
                type="button"
                disabled={Boolean(busy)}
                onClick={() => check(mailbox)}
                style={{ ...fieldStyle, width: 'auto', height: 27 }}
              >
                Check
              </button>
              <button
                type="button"
                disabled={Boolean(busy)}
                onClick={() => disconnect(mailbox)}
                style={{ ...fieldStyle, width: 'auto', height: 27 }}
              >
                Disconnect
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
