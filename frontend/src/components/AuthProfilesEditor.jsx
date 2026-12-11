// Auth profile metadata editor shared by scan creation and the scan detail page.
//
// Profiles never carry secret values over the API. The operator supplies only a
// label, kind, role and the filename of a 0600 JSON file that already exists on
// the engine host under auth-profiles/<scan id>/.
import { useEffect, useState } from 'react';
import { api } from '../api/client.js';
import MailboxConnections from './MailboxConnections.jsx';

export const AUTH_PROFILE_KINDS = [
  ['cookie', 'Cookie'],
  ['bearer', 'Bearer token'],
  ['basic', 'Basic auth'],
  ['header', 'Custom header'],
  ['form', 'Browser login'],
];

const AUTH_PROFILE_LABEL_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/i;

export const blankAuthProfile = () => ({ label: '', kind: 'cookie', role: '', secretRef: '', mailboxConnectionId: '' });

export function validateAuthProfiles(profiles = []) {
  const problems = {};
  const seen = new Set();
  profiles.forEach((profile, index) => {
    const row = {};
    const label = profile.label.trim();
    if (!AUTH_PROFILE_LABEL_RE.test(label)) row.label = 'Use 1–40 letters, numbers, _ or -. At least one label.';
    else if (seen.has(label.toLowerCase())) row.label = 'Duplicate label.';
    else seen.add(label.toLowerCase());
    if (profile.role.trim().length > 40) row.role = '40 characters max.';
    const secretRef = profile.secretRef.trim();
    if (secretRef && (secretRef.includes('/') || secretRef.includes('\\') || secretRef.startsWith('.'))) {
      row.secretRef = 'Plain filename only, e.g. admin.json.';
    }
    if (Object.keys(row).length) problems[index] = row;
  });
  return problems;
}

export function authProfilesPayload(profiles = []) {
  return profiles.map((profile) => ({
    ...(profile.id ? { id: profile.id } : {}),
    label: profile.label.trim(),
    kind: profile.kind,
    role: profile.role.trim() || null,
    ...(profile.secretRef.trim() ? { secret_ref: profile.secretRef.trim() } : {}),
    ...(profile.mailboxConnectionId ? { mailbox_connection_id: profile.mailboxConnectionId } : {}),
  }));
}

// Convert API metadata into editable rows. Status and last error are runtime
// facts, not part of the draft.
export function authProfilesFromApi(profiles = []) {
  return profiles.map((profile) => ({
    ...(profile.id ? { id: String(profile.id) } : {}),
    label: profile.label || '',
    kind: AUTH_PROFILE_KINDS.some(([value]) => value === profile.kind) ? profile.kind : 'cookie',
    role: profile.role || '',
    secretRef: profile.secretRef || '',
    mailboxConnectionId: profile.mailboxConnectionId || '',
  }));
}

function Field({ label, children }) {
  return (
    <div>
      <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)', marginBottom: 5 }}>
        {label}
      </div>
      {children}
    </div>
  );
}

function FieldError({ children }) {
  return (
    <div className="mono" style={{ fontSize: 10.5, color: 'var(--fail)', marginTop: 5 }}>
      {children}
    </div>
  );
}

const inputStyle = {
  width: '100%',
  height: 36,
  padding: '0 12px',
  border: '1px solid var(--border)',
  borderRadius: 7,
  background: 'var(--surface)',
  color: 'var(--text)',
  fontSize: 12.5,
  outline: 'none',
};

export default function AuthProfilesEditor({
  profiles = [],
  onChange,
  disabled = false,
  compact = false,
  automaticDefault = false,
}) {
  const problems = validateAuthProfiles(profiles);
  const [mailboxes, setMailboxes] = useState([]);
  const [identities, setIdentities] = useState([]);
  const [defaultWebAuth, setDefaultWebAuth] = useState(null);
  const [mailboxManagerOpen, setMailboxManagerOpen] = useState(false);
  const [identityManagerOpen, setIdentityManagerOpen] = useState(false);
  const [editingIdentity, setEditingIdentity] = useState(null);
  const [identityDraft, setIdentityDraft] = useState({
    label: '',
    username: '',
    email: '',
    password: '',
    totpSecret: '',
    loginUrl: '',
    signupUrl: '',
    passwordlessLogin: false,
    allowSignup: true,
    regenerateTargetPassword: false,
  });
  const [identityBusy, setIdentityBusy] = useState(false);
  const [identityError, setIdentityError] = useState('');
  const refreshIdentities = async () => {
    const result = await api.authIdentities();
    setIdentities(result.identities || []);
  };
  useEffect(() => {
    let active = true;
    api
      .mailboxConnections()
      .then((result) => {
        if (active) setMailboxes(result.mailboxes || []);
      })
      .catch(() => {});
    api
      .authIdentities()
      .then((result) => {
        if (active) {
          setIdentities(result.identities || []);
          setDefaultWebAuth(result.defaultWebAuth || null);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);
  const update = (index, patch) =>
    onChange(profiles.map((profile, i) => (i === index ? { ...profile, ...patch } : profile)));
  const remove = (index) => onChange(profiles.filter((_, i) => i !== index));
  const add = () => {
    if (profiles.length < 10) onChange([...profiles, blankAuthProfile()]);
  };
  const createIdentity = async (event) => {
    event.preventDefault();
    setIdentityBusy(true);
    setIdentityError('');
    try {
      const result = editingIdentity
        ? await api.updateAuthIdentity(editingIdentity.id, identityDraft)
        : await api.createAuthIdentity(identityDraft);
      const identity = result.identity;
      if (editingIdentity) {
        await refreshIdentities();
      } else {
        setIdentities((current) => [...current, identity].sort((a, b) => a.label.localeCompare(b.label)));
      }
      setEditingIdentity(null);
      setIdentityDraft({
        label: '',
        username: '',
        email: '',
        password: '',
        totpSecret: '',
        loginUrl: '',
        signupUrl: '',
        passwordlessLogin: false,
        allowSignup: true,
        regenerateTargetPassword: false,
      });
    } catch (error) {
      setIdentityError(error.message || 'Could not save the browser identity.');
    } finally {
      setIdentityBusy(false);
    }
  };
  const editIdentity = (identity) => {
    setEditingIdentity(identity);
    setIdentityDraft({
      label: identity.label || '',
      username: identity.username || '',
      email: identity.email || '',
      password: '',
      totpSecret: '',
      loginUrl: identity.loginUrl || '',
      signupUrl: identity.signupUrl || '',
      passwordlessLogin: identity.passwordlessLogin === true,
      allowSignup: identity.signupEnabled === true,
      regenerateTargetPassword: false,
    });
  };
  const cancelIdentityEdit = () => {
    setEditingIdentity(null);
    setIdentityDraft({
      label: '',
      username: '',
      email: '',
      password: '',
      totpSecret: '',
      loginUrl: '',
      signupUrl: '',
      passwordlessLogin: false,
      allowSignup: true,
      regenerateTargetPassword: false,
    });
  };
  const deleteIdentity = async (identity) => {
    setIdentityBusy(true);
    setIdentityError('');
    try {
      await api.deleteAuthIdentity(identity.id);
      await refreshIdentities();
    } catch (error) {
      setIdentityError(error.message || 'Could not remove the identity.');
    } finally {
      setIdentityBusy(false);
    }
  };

  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 12,
        background: 'var(--surface-2)',
        padding: compact ? 12 : 14,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 10 }}>
        <div>
          <div style={{ fontSize: 12.5, fontWeight: 600 }}>Auth profiles · optional</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 2 }}>
            Scan profiles store metadata only. Browser identities and mailbox credentials are written to restricted
            engine-local files, never Postgres.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6 }}>
          <button
            type="button"
            onClick={() => setIdentityManagerOpen((value) => !value)}
            disabled={disabled}
            style={{
              height: 30,
              padding: '0 9px',
              borderRadius: 7,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
              color: 'var(--text-2)',
              fontSize: 11,
              cursor: disabled ? 'not-allowed' : 'pointer',
              font: 'inherit',
              flex: 'none',
            }}
          >
            {identityManagerOpen ? 'Hide identities' : 'Browser identities'}
          </button>
          <button
            type="button"
            onClick={() => setMailboxManagerOpen((value) => !value)}
            disabled={disabled}
            style={{
              height: 30,
              padding: '0 9px',
              borderRadius: 7,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
              color: 'var(--text-2)',
              fontSize: 11,
              cursor: disabled ? 'not-allowed' : 'pointer',
              font: 'inherit',
              flex: 'none',
            }}
          >
            {mailboxManagerOpen ? 'Hide mailboxes' : 'Mailboxes'}
          </button>
          <button
            type="button"
            onClick={add}
            disabled={disabled || profiles.length >= 10}
            style={{
              height: 30,
              padding: '0 12px',
              borderRadius: 7,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
              color: 'var(--text-2)',
              fontSize: 12,
              cursor: disabled || profiles.length >= 10 ? 'not-allowed' : 'pointer',
              font: 'inherit',
              flex: 'none',
            }}
          >
            Add profile
          </button>
        </div>
      </div>

      {automaticDefault && defaultWebAuth && (
        <div style={{ fontSize: 11.5, color: 'var(--text-2)', marginTop: 9 }}>
          Default account <strong>{defaultWebAuth.email || defaultWebAuth.identityLabel}</strong> is attached
          automatically to every new live web scan, including scans with additional profiles.
        </div>
      )}

      {identityManagerOpen && (
        <div style={{ border: '1px solid var(--border)', borderRadius: 9, padding: 10, marginTop: 10 }}>
          <div style={{ fontSize: 11, color: 'var(--text-3)', marginBottom: 8 }}>
            Add a dedicated target test identity. Its email is the account identifier and its password is the
            target-site password. A connected mailbox is only a verification inbox for signup activation, OTP, or magic
            links.
          </div>
          <form
            onSubmit={createIdentity}
            style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 7 }}
          >
            {[
              ['label', 'Identity label', 'e.g. staging-admin', 'text'],
              ['username', 'Username', 'test username', 'text'],
              ['email', 'Email', 'test account email', 'email'],
              [
                'password',
                identityDraft.allowSignup ? 'Target account password · optional' : 'Target account password',
                identityDraft.allowSignup
                  ? editingIdentity
                    ? 'leave blank to keep the saved target password'
                    : 'leave blank to generate and store one securely'
                  : 'password used on the target site',
                'password',
              ],
              ['totpSecret', 'TOTP seed · optional', 'base32 authenticator seed', 'password'],
              ['loginUrl', 'Login URL · optional', 'https://target.example/login', 'url'],
              ['signupUrl', 'Signup URL · optional', 'https://target.example/signup', 'url'],
            ].map(([key, label, placeholder, type]) => (
              <label key={key} style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                {label}
                <input
                  aria-label={label}
                  type={type}
                  autoComplete={type === 'password' ? 'new-password' : 'off'}
                  required={
                    key === 'label' ||
                    (key === 'username' && !identityDraft.email) ||
                    (key === 'email' && identityDraft.allowSignup) ||
                    (key === 'password' && !editingIdentity && !identityDraft.passwordlessLogin && !identityDraft.allowSignup)
                  }
                  placeholder={placeholder}
                  value={identityDraft[key]}
                  onChange={(event) => setIdentityDraft((current) => ({ ...current, [key]: event.target.value }))}
                  style={{ ...inputStyle, marginTop: 3 }}
                />
              </label>
            ))}
            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 10.5, color: 'var(--text-3)' }}>
              <input
                type="checkbox"
                checked={identityDraft.passwordlessLogin}
                onChange={(event) =>
                  setIdentityDraft((current) => ({
                    ...current,
                    passwordlessLogin: event.target.checked,
                    allowSignup: event.target.checked ? false : current.allowSignup,
                  }))
                }
              />
              This target account intentionally uses passwordless sign-in
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 10.5, color: 'var(--text-3)' }}>
              <input
                type="checkbox"
                checked={identityDraft.allowSignup}
                onChange={(event) =>
                  setIdentityDraft((current) => ({
                    ...current,
                    allowSignup: event.target.checked,
                    passwordlessLogin: event.target.checked ? false : current.passwordlessLogin,
                  }))
                }
              />
              Let the agent create this dedicated test account if it does not exist
            </label>
            {editingIdentity && identityDraft.allowSignup && (
              <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 10.5, color: 'var(--text-3)' }}>
                <input
                  type="checkbox"
                  checked={identityDraft.regenerateTargetPassword}
                  onChange={(event) =>
                    setIdentityDraft((current) => ({
                      ...current,
                      regenerateTargetPassword: event.target.checked,
                      password: '',
                    }))
                  }
                />
                Replace the saved target password with a generated one and allow one-time signup
              </label>
            )}
            <div style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
              On first use, the browser tries the observed signup route (or the optional URL above), reads activation
              from the selected mailbox, and then signs in. A generated target-site password is stored locally when
              blank. If signup reports that the account already exists, a supplied target-site password is used to sign
              in. The mailbox password is only for reading activation messages; it is never submitted to the target.
            </div>
            <button
              type="submit"
              disabled={disabled || identityBusy}
              style={{ ...inputStyle, alignSelf: 'end', cursor: identityBusy ? 'wait' : 'pointer' }}
            >
              {identityBusy ? 'Saving…' : editingIdentity ? 'Update identity securely' : 'Save identity securely'}
            </button>
            {editingIdentity && (
              <button type="button" onClick={cancelIdentityEdit} disabled={disabled || identityBusy} style={inputStyle}>
                Cancel edit
              </button>
            )}
          </form>
          {identityError && (
            <div role="alert" style={{ marginTop: 7, color: 'var(--fail)', fontSize: 11 }}>
              {identityError}
            </div>
          )}
          {identities.length > 0 && (
            <div style={{ display: 'grid', gap: 5, marginTop: 9 }}>
              {identities.map((identity) => (
                <div key={identity.id} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11 }}>
                  <span style={{ fontWeight: 600 }}>{identity.label}</span>
                  <span style={{ color: 'var(--text-3)' }}>
                    {identity.kind}
                    {identity.signupEnabled ? ' · signup enabled' : ''}
                    {identity.passwordGenerated ? ' · generated target password' : ''}
                    {identity.passwordlessLogin ? ' · passwordless' : ''}
                  </span>
                  <button
                    type="button"
                    disabled={disabled || identityBusy}
                    onClick={() => editIdentity(identity)}
                    style={{ ...inputStyle, width: 'auto', height: 26, cursor: 'pointer' }}
                  >
                    Edit
                  </button>
                  <button
                    type="button"
                    disabled={disabled || identityBusy}
                    onClick={() => deleteIdentity(identity)}
                    style={{ ...inputStyle, width: 'auto', height: 26, marginLeft: 'auto', cursor: 'pointer' }}
                  >
                    Delete
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {mailboxManagerOpen && <MailboxConnections mailboxes={mailboxes} onChange={setMailboxes} compact={compact} />}

      {profiles.length === 0 ? (
        <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 10 }}>
          Without profiles the scan tests unauthenticated surfaces. Add two role profiles to prove access-control and
          BOLA findings.
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 12 }}>
          {profiles.map((profile, index) => {
            const rowProblems = problems[index] || {};
            return (
              <div
                key={index}
                style={{
                  border: '1px solid var(--border)',
                  borderRadius: 9,
                  padding: 11,
                  background: 'var(--surface)',
                }}
              >
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 150px 150px', gap: 9 }}>
                  <Field label="label">
                    <input
                      className="mono"
                      spellCheck={false}
                      value={profile.label}
                      placeholder="admin"
                      disabled={disabled}
                      onChange={(e) => update(index, { label: e.target.value })}
                      style={{ ...inputStyle, borderColor: rowProblems.label ? 'var(--fail)' : 'var(--border)' }}
                    />
                    {rowProblems.label && <FieldError>{rowProblems.label}</FieldError>}
                  </Field>
                  <Field label="kind">
                    <select
                      value={profile.kind}
                      disabled={disabled}
                      onChange={(e) => update(index, { kind: e.target.value })}
                      aria-label={`Kind for auth profile ${index + 1}`}
                      style={{ ...inputStyle, padding: '0 8px' }}
                    >
                      {AUTH_PROFILE_KINDS.map(([value, label]) => (
                        <option key={value} value={value}>
                          {label}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="role · optional">
                    <input
                      className="mono"
                      spellCheck={false}
                      value={profile.role}
                      placeholder="admin"
                      disabled={disabled}
                      onChange={(e) => update(index, { role: e.target.value })}
                      style={{ ...inputStyle, borderColor: rowProblems.role ? 'var(--fail)' : 'var(--border)' }}
                    />
                    {rowProblems.role && <FieldError>{rowProblems.role}</FieldError>}
                  </Field>
                </div>
                {profile.kind === 'form' && (
                  <div style={{ marginTop: 9 }}>
                    <Field label="test identity">
                      <select
                        value={identities.find((identity) => profile.secretRef === `${identity.id}.json`)?.id || ''}
                        disabled={disabled}
                        onChange={(event) =>
                          update(index, { secretRef: event.target.value ? `${event.target.value}.json` : '' })
                        }
                        aria-label={`Browser identity for auth profile ${index + 1}`}
                        style={{ ...inputStyle, padding: '0 8px' }}
                      >
                        <option value="">Choose a saved browser identity</option>
                        {identities.map((identity) => (
                          <option key={identity.id} value={identity.id}>
                            {identity.label}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label="verification inbox · optional">
                      <select
                        value={profile.mailboxConnectionId || ''}
                        disabled={disabled}
                        onChange={(event) => update(index, { mailboxConnectionId: event.target.value })}
                        aria-label={`Mailbox for auth profile ${index + 1}`}
                        style={{ ...inputStyle, padding: '0 8px' }}
                      >
                        <option value="">No mailbox connected</option>
                        {mailboxes.map((mailbox) => (
                          <option key={mailbox.id} value={mailbox.id}>
                            {mailbox.label} · {mailbox.address} · {mailbox.status}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <div style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 5 }}>
                      The browser fills the account identifier, target password, and optional TOTP seed locally. The
                      selected mailbox receives signup verification, email OTP, or magic links; its password is never
                      used as the target account password.
                    </div>
                  </div>
                )}
                {profile.kind !== 'form' && (
                  <div style={{ display: 'flex', alignItems: 'flex-end', gap: 9, marginTop: 9 }}>
                    <div style={{ flex: 1 }}>
                      <Field label="secret filename · optional">
                        <input
                          className="mono"
                          spellCheck={false}
                          value={profile.secretRef}
                          placeholder={`${profile.label.trim() || 'label'}.json`}
                          disabled={disabled}
                          onChange={(e) => update(index, { secretRef: e.target.value })}
                          style={{
                            ...inputStyle,
                            borderColor: rowProblems.secretRef ? 'var(--fail)' : 'var(--border)',
                          }}
                        />
                      </Field>
                    </div>
                    <button
                      type="button"
                      onClick={() => remove(index)}
                      disabled={disabled}
                      style={{
                        height: 36,
                        padding: '0 12px',
                        borderRadius: 7,
                        border: '1px solid var(--border)',
                        background: 'var(--surface)',
                        color: 'var(--text-2)',
                        fontSize: 12,
                        cursor: disabled ? 'not-allowed' : 'pointer',
                        font: 'inherit',
                      }}
                    >
                      Remove
                    </button>
                  </div>
                )}
                {rowProblems.secretRef && <FieldError>{rowProblems.secretRef}</FieldError>}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
