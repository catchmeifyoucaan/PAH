import { useCallback, useEffect, useState } from 'react';

import { api, apiErrorMessages } from '../api/client.js';
import { Button, Spinner } from './ui.jsx';

export default function BoxConnectionPanel() {
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState('');

  const refresh = useCallback(async () => {
    setError(null);
    try {
      setStatus(await api.boxConnection());
    } catch (nextError) {
      setError(nextError);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const query = new URLSearchParams(window.location.search);
    if (query.get('box') === 'connected') {
      setNotice('Box authorization completed. Run a health check to confirm the MCP connection.');
      query.delete('box');
      const rest = query.toString();
      window.history.replaceState({}, '', `${window.location.pathname}${rest ? `?${rest}` : ''}`);
    }
    refresh();
  }, [refresh]);

  const connect = async () => {
    setWorking(true);
    setError(null);
    setNotice('');
    try {
      const result = await api.startBoxConnection();
      if (result.authorizationUrl) {
        window.location.assign(result.authorizationUrl);
        return;
      }
      await refresh();
      setNotice('Box is connected. Run a health check before evaluating it for scan use.');
    } catch (nextError) {
      setError(nextError);
    } finally {
      setWorking(false);
    }
  };

  const check = async () => {
    setWorking(true);
    setError(null);
    setNotice('');
    try {
      const result = await api.checkBoxConnection();
      await refresh();
      setNotice(
        result.browserToolsAvailable > 0
          ? 'Box MCP responded and browser actions are available. Playwright remains active until the scope gate passes.'
          : 'Box MCP responded, but no browser actions were found. Playwright remains active.'
      );
    } catch (nextError) {
      setError(nextError);
      try {
        setStatus(await api.boxConnection());
      } catch {
        // Preserve the health-check error when a status refresh also fails.
      }
    } finally {
      setWorking(false);
    }
  };

  const disconnect = async () => {
    if (!window.confirm('Remove the Box OAuth credentials stored by Open·kritt?')) return;
    setWorking(true);
    setError(null);
    setNotice('');
    try {
      await api.disconnectBox();
      await refresh();
      setNotice('The local Box connection was removed. Revoke Open·kritt in Box Access if you also want to remove its authorization there.');
    } catch (nextError) {
      setError(nextError);
    } finally {
      setWorking(false);
    }
  };

  const messages = error ? apiErrorMessages(error) : [];

  return (
    <section className="settings-section">
      <div className="settings-section-heading">
        <div>
          <h2>Box browser connection</h2>
          <p>Connect Open·kritt to Box with its own OAuth grant. The ChatGPT plugin session is not shared with this app.</p>
        </div>
        <div className="settings-actions">
          <Button variant="ghost" onClick={refresh} disabled={loading || working}>
            Refresh
          </Button>
        </div>
      </div>

      {loading && !status && <Spinner label="Checking Box connection…" />}
      {messages.length > 0 && (
        <div className="settings-error" role="alert">
          {messages.map((message) => (
            <div key={message}>{message}</div>
          ))}
        </div>
      )}
      {notice && <div className="settings-notice" role="status">{notice}</div>}

      {status && (
        <div className="settings-box-grid">
          <article className="settings-card">
            <div className="settings-card-topline">
              <h3>Connection</h3>
              <span className={`settings-badge ${status.connected ? 'settings-badge-live' : 'settings-badge-muted'}`}>
                {status.connected ? 'Connected' : 'Not connected'}
              </span>
            </div>
            <p>
              {status.connected
                ? status.lastHealth?.state === 'healthy'
                  ? `MCP responding; ${status.lastHealth.browserToolsAvailable} browser actions detected.`
                  : 'OAuth credentials are stored encrypted on the engine host.'
                : 'Authorize Open·kritt as a separate MCP client. Box may wake during connection checks.'}
            </p>
            {!status.storageConfigured && (
              <div className="settings-field-warning">
                Configure OPEN_KRITT_BOX_VAULT_KEY on the server before connecting. It must be a private 64-character hex key.
              </div>
            )}
            <div className="settings-actions settings-box-actions">
              {!status.connected ? (
                <Button onClick={connect} disabled={working || !status.storageConfigured}>
                  {working ? 'Connecting…' : 'Connect with Box OAuth'}
                </Button>
              ) : (
                <>
                  <Button onClick={check} disabled={working}>
                    {working ? 'Checking…' : 'Health check'}
                  </Button>
                  <Button variant="danger" onClick={disconnect} disabled={working}>
                    Disconnect locally
                  </Button>
                </>
              )}
            </div>
            {status.connected && (
              <p className="settings-box-footnote">
                To revoke the OAuth grant at Simular, use{' '}
                <a href="https://box.simular.ai/access" target="_blank" rel="noreferrer">Box Access</a>.
              </p>
            )}
          </article>

          <article className="settings-card">
            <div className="settings-card-topline">
              <h3>Scan browser</h3>
              <span className="settings-badge settings-badge-live">Playwright active</span>
            </div>
            <p>{status.scopeGate.reason}</p>
            <div className="settings-box-provider">
              <label htmlFor="box-provider">Browser provider</label>
              <select id="box-provider" value="playwright" disabled>
                <option value="playwright">Playwright</option>
                <option value="box" disabled>Box — scope gate required</option>
              </select>
            </div>
            <div className="settings-card-meta">
              <span>Scope gate</span>
              <span className="settings-badge settings-badge-muted">{status.scopeGate.state}</span>
            </div>
          </article>
        </div>
      )}
    </section>
  );
}
